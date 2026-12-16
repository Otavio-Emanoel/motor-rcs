//! Pinned Thread-per-Core worker executing a dedicated `current_thread` Tokio
//! runtime, WAL shard, TimingWheel, FSM, DLQ, HTTP/2 RBM pool, and SMPP 3.4 client.

use std::cell::RefCell;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use bytes::Bytes;
use core_affinity::CoreId;
use smpp_client::SmppClient;
use timing_wheel::TimingWheel;
use tokio::sync::{oneshot, Notify};
use wal::{WalConfig, WalWriter};
use xxhash_rust::xxh3::xxh3_64;

use crate::demo::DemoEventBus;
use crate::dlq::DeadLetterQueue;
use crate::fsm::{rcs_payload_to_sms_text, MessageEntry, MessageState, WebhookOutcome};
use crate::rbm_pool::{RbmClientPool, RbmOutcome};
use crate::ring::LockFreeRingBuffer;
use crate::telemetry::{TelemetryCollector, TelemetryEvent};

/// Webhook event types emitted by RBM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RbmWebhookEvent {
    Delivered,
    Read,
}

/// Commands routed to a pinned worker via its lock-free ring buffer.
pub enum WorkerCommand {
    SendMessage {
        msg_id: String,
        msisdn: String,
        payload: Bytes,
        wal_ack: oneshot::Sender<Result<(), ()>>,
    },
    RbmWebhook {
        msg_id: String,
        event: RbmWebhookEvent,
    },
}

/// Shared atomic metrics across the engine.
#[derive(Default)]
pub struct EngineMetrics {
    pub accepted: AtomicU64,
    pub dispatched_rbm: AtomicU64,
    pub delivered_rcs: AtomicU64,
    pub read_rcs: AtomicU64,
    pub fallback_sms: AtomicU64,
    pub sent_sms: AtomicU64,
    pub delivered_sms: AtomicU64,
    pub late_rcs_discarded: AtomicU64,
    pub hmac_invalid: AtomicU64,
    pub dlq_enqueued: AtomicU64,
    pub dlq_pending: AtomicU64,
    pub failed: AtomicU64,
    pub duplicate_deliveries: AtomicU64,
    pub rbm_errors: AtomicU64,
    pub ring_full: AtomicU64,
    pub wal_errors: AtomicU64,
    pub duplicate_idempotency: AtomicU64,
    pub rate_limited: AtomicU64,
}

/// Handle used by the HTTP/2 edge server to push commands into a worker's ring buffer.
pub struct WorkerHandle {
    pub id: usize,
    ring: Arc<LockFreeRingBuffer<WorkerCommand>>,
    notify: Arc<Notify>,
    shutdown: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl WorkerHandle {
    /// Attempts to enqueue a command into this worker's lock-free ring buffer.
    #[inline]
    pub fn try_enqueue(&self, cmd: WorkerCommand) -> Result<(), WorkerCommand> {
        self.ring.try_push(cmd)?;
        self.notify.notify_one();
        Ok(())
    }

    pub fn shutdown(&self) {
        self.shutdown.store(true, Ordering::Release);
        self.notify.notify_one();
    }
}

impl Drop for WorkerHandle {
    fn drop(&mut self) {
        self.shutdown();
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

/// Configuration for spawning pinned workers.
#[derive(Clone, Debug)]
pub struct WorkerConfig {
    pub ring_capacity: usize,
    pub wal_dir: PathBuf,
    pub wal_config: WalConfig,
    pub rbm_addr: SocketAddr,
    pub rbm_pool_size: usize,
    pub smpp_addr: Option<SocketAddr>,
    pub rcs_timeout: Duration,
    pub telemetry: Option<Arc<TelemetryCollector>>,
    pub demo_bus: Option<DemoEventBus>,
}

/// Spawns `num_workers` OS threads pinned to available CPU cores.
pub fn spawn_workers(
    num_workers: usize,
    config: &WorkerConfig,
    metrics: Arc<EngineMetrics>,
) -> anyhow::Result<Vec<WorkerHandle>> {
    let available_cores = core_affinity::get_core_ids().unwrap_or_default();
    let mut handles = Vec::with_capacity(num_workers);

    for id in 0..num_workers {
        let core_id: Option<CoreId> = if available_cores.is_empty() {
            None
        } else {
            Some(available_cores[id % available_cores.len()])
        };

        let ring = Arc::new(LockFreeRingBuffer::with_capacity(config.ring_capacity));
        let notify = Arc::new(Notify::new());
        let shutdown = Arc::new(AtomicBool::new(false));

        let w_ring = Arc::clone(&ring);
        let w_notify = Arc::clone(&notify);
        let w_shutdown = Arc::clone(&shutdown);
        let w_metrics = Arc::clone(&metrics);
        let w_config = config.clone();

        let thread = thread::Builder::new()
            .name(format!("engine-worker-{id}"))
            .spawn(move || {
                if let Some(cid) = core_id {
                    let pinned = core_affinity::set_for_current(cid);
                    tracing::info!(worker = id, core = cid.id, pinned, "worker thread started");
                } else {
                    tracing::info!(worker = id, "worker thread started (no core_affinity)");
                }

                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("failed to build current_thread tokio runtime");

                let local = tokio::task::LocalSet::new();
                rt.block_on(local.run_until(run_worker_loop(
                    id,
                    w_config,
                    w_ring,
                    w_notify,
                    w_shutdown,
                    w_metrics,
                )));
            })?;

        handles.push(WorkerHandle {
            id,
            ring,
            notify,
            shutdown,
            thread: Some(thread),
        });
    }

    Ok(handles)
}

struct WorkerLocalState {
    fsm: HashMap<String, MessageEntry>,
    wheel: TimingWheel<String>,
    dlq: DeadLetterQueue,
    metrics: Arc<EngineMetrics>,
    smpp: Option<Arc<SmppClient>>,
    telemetry: Arc<TelemetryCollector>,
    demo_bus: DemoEventBus,
    rcs_timeout: Duration,
}

impl WorkerLocalState {
    #[inline]
    fn emit_event(&self, msg_id: &str, msisdn: &str, channel: &'static str, status: &'static str) {
        self.telemetry.emit(TelemetryEvent {
            message_id: msg_id.to_string(),
            campaign_id: "camp-default",
            client_id: "default",
            msisdn_hash: xxh3_64(msisdn.as_bytes()),
            channel,
            status,
            latency_us: 150,
            timestamp_ms: TelemetryEvent::now_ms(),
        });
        self.demo_bus
            .emit_if_demo(msg_id, msisdn, channel, status, None);
    }

    fn trigger_fallback(&mut self, msg_id: &str) {
        let Some(entry) = self.fsm.get_mut(msg_id) else {
            return;
        };

        // Invariant check: never fallback if RCS already confirmed
        if matches!(entry.state, MessageState::DeliveredRcs | MessageState::ReadRcs) {
            self.metrics.duplicate_deliveries.fetch_add(1, Ordering::Relaxed);
            return;
        }

        if !entry.trigger_fallback() {
            return;
        }

        self.metrics.fallback_sms.fetch_add(1, Ordering::Relaxed);
        let msisdn = entry.msisdn.clone();
        let payload = entry.payload.clone();
        let sms_text = rcs_payload_to_sms_text(&payload);
        let msg_id_owned = msg_id.to_string();
        let metrics = Arc::clone(&self.metrics);
        let telemetry = Arc::clone(&self.telemetry);
        let msisdn_hash = xxh3_64(msisdn.as_bytes());
        telemetry.emit(TelemetryEvent {
            message_id: msg_id_owned.clone(),
            campaign_id: "camp-default",
            client_id: "default",
            msisdn_hash,
            channel: "SMS",
            status: "FALLBACK_SMS",
            latency_us: 200,
            timestamp_ms: TelemetryEvent::now_ms(),
        });
        self.demo_bus
            .emit_if_demo(&msg_id_owned, &msisdn, "SMS", "FALLBACK_SMS", Some(&sms_text));

        if let Some(smpp) = self.smpp.as_ref().map(Arc::clone) {
            if entry.mark_sent_sms() {
                metrics.sent_sms.fetch_add(1, Ordering::Relaxed);
                telemetry.emit(TelemetryEvent {
                    message_id: msg_id_owned.clone(),
                    campaign_id: "camp-default",
                    client_id: "default",
                    msisdn_hash,
                    channel: "SMS",
                    status: "SENT_SMS",
                    latency_us: 250,
                    timestamp_ms: TelemetryEvent::now_ms(),
                });
                self.demo_bus
                    .emit_if_demo(&msg_id_owned, &msisdn, "SMS", "SENT_SMS", Some(&sms_text));
                tokio::task::spawn_local(async move {
                    match smpp.submit_sm("MotorRCS", &msisdn, sms_text.as_bytes()).await {
                        Ok(_resp) => {}
                        Err(err) => {
                            tracing::debug!(msg_id = %msg_id_owned, error = %err, "SMPP fallback submit_sm failed");
                        }
                    }
                });
            }
        } else {
            // No SMPP server configured: still mark SentSms for FSM completeness
            let _ = entry.mark_sent_sms();
            metrics.sent_sms.fetch_add(1, Ordering::Relaxed);
            self.demo_bus
                .emit_if_demo(&msg_id_owned, &msisdn, "SMS", "SENT_SMS", Some(&sms_text));
        }
        if !msg_id.starts_with("demo-") {
            self.fsm.remove(msg_id);
        }
    }
}

async fn run_worker_loop(
    worker_id: usize,
    config: WorkerConfig,
    ring: Arc<LockFreeRingBuffer<WorkerCommand>>,
    notify: Arc<Notify>,
    shutdown: Arc<AtomicBool>,
    metrics: Arc<EngineMetrics>,
) {
    let wal_path = config.wal_dir.join(format!("worker_{worker_id}.wal"));
    let wal = match WalWriter::open(&wal_path, config.wal_config) {
        Ok(w) => Arc::new(w),
        Err(err) => {
            tracing::error!(worker = worker_id, error = %err, "failed to open worker WAL");
            return;
        }
    };

    let rbm_pool = Arc::new(RbmClientPool::new(config.rbm_addr, config.rbm_pool_size));
    rbm_pool.warmup().await;

    let telemetry = config
        .telemetry
        .clone()
        .unwrap_or_else(TelemetryCollector::noop);
    let demo_bus = config.demo_bus.clone().unwrap_or_default();

    let smpp = if let Some(smpp_addr) = config.smpp_addr {
        match SmppClient::connect(smpp_addr, &format!("motor-{worker_id}"), "secret", 256).await {
            Ok((client, mut dlr_rx)) => {
                let m = Arc::clone(&metrics);
                let tel = Arc::clone(&telemetry);
                let bus = demo_bus.clone();
                tokio::task::spawn_local(async move {
                    while let Some(dlr) = dlr_rx.recv().await {
                        m.delivered_sms.fetch_add(1, Ordering::Relaxed);
                        tel.emit(TelemetryEvent {
                            message_id: dlr.source.clone(),
                            campaign_id: "camp-default",
                            client_id: "default",
                            msisdn_hash: xxh3_64(dlr.destination.as_bytes()),
                            channel: "SMS",
                            status: "DELIVERED_SMS",
                            latency_us: 1000,
                            timestamp_ms: TelemetryEvent::now_ms(),
                        });
                        // In smpp-mock, deliver_sm swaps source/destination so dlr.source is the phone MSISDN
                        bus.emit_if_demo(
                            "demo-dlr",
                            &dlr.source,
                            "SMS",
                            "DELIVERED_SMS",
                            Some(&dlr.text),
                        );
                    }
                });
                Some(Arc::new(client))
            }
            Err(err) => {
                tracing::warn!(worker = worker_id, error = %err, "failed to connect SMPP client");
                None
            }
        }
    } else {
        None
    };

    let local_state = Rc::new(RefCell::new(WorkerLocalState {
        fsm: HashMap::with_capacity(8192),
        wheel: TimingWheel::with_capacity(16_384),
        dlq: DeadLetterQueue::new(50, 2000, 3),
        metrics: Arc::clone(&metrics),
        smpp,
        telemetry,
        demo_bus,
        rcs_timeout: config.rcs_timeout,
    }));

    struct PendingSend {
        msg_id: String,
        msisdn: String,
        payload: Bytes,
        wal_ack: oneshot::Sender<Result<(), ()>>,
    }

    let mut send_batch: Vec<PendingSend> = Vec::with_capacity(512);
    let mut expired_ids: Vec<String> = Vec::with_capacity(256);
    let mut dlq_ready = Vec::with_capacity(64);
    let mut tick_interval = tokio::time::interval(Duration::from_millis(100));
    tick_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        while send_batch.len() < 512 {
            match ring.try_pop() {
                Some(WorkerCommand::SendMessage {
                    msg_id,
                    msisdn,
                    payload,
                    wal_ack,
                }) => {
                    send_batch.push(PendingSend {
                        msg_id,
                        msisdn,
                        payload,
                        wal_ack,
                    });
                }
                Some(WorkerCommand::RbmWebhook { msg_id, event }) => {
                    let mut st = local_state.borrow_mut();
                    let (outcome, is_delivered) = if let Some(entry) = st.fsm.get_mut(&msg_id) {
                        match event {
                            RbmWebhookEvent::Delivered => (entry.on_rcs_delivered(), true),
                            RbmWebhookEvent::Read => (entry.on_rcs_read(), false),
                        }
                    } else {
                        (WebhookOutcome::Discarded, true)
                    };

                    match outcome {
                        WebhookOutcome::Accepted(maybe_timer) => {
                            if let Some(h) = maybe_timer {
                                st.wheel.cancel(h);
                            }
                            let msisdn_copy = st
                                .fsm
                                .get(&msg_id)
                                .map(|e| e.msisdn.clone())
                                .unwrap_or_default();
                            if is_delivered {
                                st.metrics.delivered_rcs.fetch_add(1, Ordering::Relaxed);
                                st.emit_event(&msg_id, &msisdn_copy, "RCS", "DELIVERED_RCS");
                                if !msg_id.starts_with("demo-") {
                                    st.fsm.remove(&msg_id);
                                }
                            } else {
                                st.metrics.read_rcs.fetch_add(1, Ordering::Relaxed);
                                st.emit_event(&msg_id, &msisdn_copy, "RCS", "READ_RCS");
                                st.fsm.remove(&msg_id);
                            }
                        }
                        WebhookOutcome::Discarded => {
                            st.metrics.late_rcs_discarded.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                None => break,
            }
        }

        if send_batch.is_empty() {
            if shutdown.load(Ordering::Acquire) {
                break;
            }
            tokio::select! {
                _ = notify.notified() => {}
                _ = tick_interval.tick() => {
                    let mut st = local_state.borrow_mut();
                    st.wheel.advance(Duration::from_millis(100), &mut expired_ids);
                    for id in expired_ids.drain(..) {
                        st.trigger_fallback(&id);
                    }
                    st.dlq.pop_ready(&mut dlq_ready);
                    for item in dlq_ready.drain(..) {
                        if let Some(entry) = st.fsm.get_mut(&item.msg_id) {
                            if entry.state == MessageState::Queued || entry.state == MessageState::SentRcs {
                                st.trigger_fallback(&item.msg_id);
                            }
                        }
                    }
                }
            }
            continue;
        }

        let mut max_seq = 0u64;
        let mut wal_ok = true;
        for item in &send_batch {
            match wal.enqueue(&item.payload) {
                Ok(seq) => {
                    if seq > max_seq {
                        max_seq = seq;
                    }
                }
                Err(err) => {
                    tracing::error!(worker = worker_id, error = %err, "WAL enqueue failed");
                    wal_ok = false;
                    break;
                }
            }
        }

        if wal_ok && max_seq > 0 {
            let wal = Arc::clone(&wal);
            let rbm_pool = Arc::clone(&rbm_pool);
            let m = Arc::clone(&metrics);
            let st_rc = Rc::clone(&local_state);
            let committed_batch = std::mem::replace(&mut send_batch, Vec::with_capacity(512));

            tokio::task::spawn_local(async move {
                let commit_ok = match wal.wait_committed(max_seq).await {
                    Ok(()) => true,
                    Err(err) => {
                        tracing::error!(worker = worker_id, error = %err, "WAL commit failed");
                        false
                    }
                };

                for PendingSend {
                    msg_id,
                    msisdn,
                    payload,
                    wal_ack,
                } in committed_batch
                {
                    if commit_ok {
                        let _ = wal_ack.send(Ok(()));
                        m.accepted.fetch_add(1, Ordering::Relaxed);

                        {
                            let mut st = st_rc.borrow_mut();
                            st.emit_event(&msg_id, &msisdn, "RCS", "QUEUED");
                            st.fsm.insert(
                                msg_id.clone(),
                                MessageEntry::new(msisdn.clone(), payload.clone()),
                            );
                        }

                        let pool = Arc::clone(&rbm_pool);
                        let m_rbm = Arc::clone(&m);
                        let st_inner = Rc::clone(&st_rc);
                        tokio::task::spawn_local(async move {
                            match pool.dispatch(&msg_id, payload.clone()).await {
                                Ok(RbmOutcome::Accepted) => {
                                    m_rbm.dispatched_rbm.fetch_add(1, Ordering::Relaxed);
                                    let mut st = st_inner.borrow_mut();
                                    let timeout = st.rcs_timeout;
                                    let msisdn_opt = st.fsm.get(&msg_id).map(|e| (e.state, e.msisdn.clone()));
                                    if let Some((MessageState::Queued, msisdn_val)) = msisdn_opt {
                                        let handle = st.wheel.schedule(timeout, msg_id.clone());
                                        if let Some(e) = st.fsm.get_mut(&msg_id) {
                                            e.mark_sent_rcs(handle);
                                        }
                                        st.emit_event(&msg_id, &msisdn_val, "RCS", "SENT_RCS");
                                    }
                                }
                                Ok(RbmOutcome::NoRcs) => {
                                    let mut st = st_inner.borrow_mut();
                                    st.trigger_fallback(&msg_id);
                                }
                                Ok(RbmOutcome::RetryableError(_)) | Err(_) => {
                                    m_rbm.rbm_errors.fetch_add(1, Ordering::Relaxed);
                                    let mut st = st_inner.borrow_mut();
                                    st.metrics.dlq_enqueued.fetch_add(1, Ordering::Relaxed);
                                    if !st.dlq.push(msg_id.clone(), msisdn.clone(), payload, 0) {
                                        if let Some(e) = st.fsm.get_mut(&msg_id) {
                                            e.mark_failed();
                                        }
                                        st.emit_event(&msg_id, &msisdn, "RCS", "FAILED");
                                        st.metrics.failed.fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                            }
                        });
                    } else {
                        m.wal_errors.fetch_add(1, Ordering::Relaxed);
                        let _ = wal_ack.send(Err(()));
                    }
                }
            });
        } else {
            for item in send_batch.drain(..) {
                metrics.wal_errors.fetch_add(1, Ordering::Relaxed);
                let _ = item.wal_ack.send(Err(()));
            }
        }
    }
}
