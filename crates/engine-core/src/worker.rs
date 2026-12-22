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
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use core_affinity::CoreId;
use fastbloom::BloomFilter;
use hdrhistogram::Histogram;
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
    UserMessage,
}

/// Single message item inside a batched worker command.
pub struct BatchMessage {
    pub msg_id: String,
    pub msisdn: String,
    pub payload: Bytes,
}

/// Commands routed to a pinned worker via its lock-free ring buffer.
pub enum WorkerCommand {
    SendMessage {
        msg_id: String,
        msisdn: String,
        payload: Bytes,
        wal_ack: oneshot::Sender<Result<(), ()>>,
    },
    SendBatch {
        items: Vec<BatchMessage>,
        wal_ack: oneshot::Sender<Result<(), ()>>,
    },
    RbmWebhook {
        msg_id: String,
        event: RbmWebhookEvent,
        enqueued_at: Instant,
    },
    /// Zero-allocation fast path for customer inbound MO messages (`USER_MESSAGE`).
    UserMessage {
        msisdn_hash: u64,
        enqueued_at: Instant,
    },
}

/// Lock-free summary + sampled HDR histogram of callback queue wait times
/// (time from edge enqueue into the worker ring buffer until worker pop).
pub struct CallbackQueueMetrics {
    pub count: AtomicU64,
    pub total_us: AtomicU64,
    pub max_us: AtomicU64,
    hist: std::sync::Mutex<Histogram<u64>>,
}

impl Default for CallbackQueueMetrics {
    fn default() -> Self {
        Self {
            count: AtomicU64::new(0),
            total_us: AtomicU64::new(0),
            max_us: AtomicU64::new(0),
            hist: std::sync::Mutex::new(
                Histogram::<u64>::new_with_bounds(1, 60_000_000, 3)
                    .expect("valid callback queue histogram bounds"),
            ),
        }
    }
}

/// Snapshot of callback queue wait times in milliseconds.
#[derive(Debug, Clone, Copy, Default)]
pub struct CallbackQueueSnapshot {
    pub samples: u64,
    pub avg_ms: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub p999_ms: f64,
    pub max_ms: f64,
}

impl CallbackQueueMetrics {
    /// Records one callback's queue wait duration in microseconds without blocking.
    #[inline]
    pub fn record(&self, waited_us: u64) {
        let clamped = waited_us.clamp(1, 60_000_000);
        let n = self.count.fetch_add(1, Ordering::Relaxed);
        self.total_us.fetch_add(waited_us, Ordering::Relaxed);
        self.max_us.fetch_max(waited_us, Ordering::Relaxed);
        if (n & 15) == 0 {
            if let Ok(mut h) = self.hist.try_lock() {
                let _ = h.record(clamped);
            }
        }
    }

    /// Returns a point-in-time snapshot in milliseconds.
    pub fn snapshot(&self) -> CallbackQueueSnapshot {
        let samples = self.count.load(Ordering::Relaxed);
        if samples == 0 {
            return CallbackQueueSnapshot::default();
        }
        let total_us = self.total_us.load(Ordering::Relaxed);
        let max_us = self.max_us.load(Ordering::Relaxed);
        let (p50, p95, p99, p999) = {
            let h = self.hist.lock().unwrap();
            (
                h.value_at_quantile(0.50) as f64 / 1000.0,
                h.value_at_quantile(0.95) as f64 / 1000.0,
                h.value_at_quantile(0.99) as f64 / 1000.0,
                h.value_at_quantile(0.999) as f64 / 1000.0,
            )
        };
        CallbackQueueSnapshot {
            samples,
            avg_ms: (total_us as f64 / samples as f64) / 1000.0,
            p50_ms: p50,
            p95_ms: p95,
            p99_ms: p99,
            p999_ms: p999,
            max_ms: max_us as f64 / 1000.0,
        }
    }
}

/// Shared atomic metrics across the engine.
#[derive(Default)]
pub struct EngineMetrics {
    pub accepted: AtomicU64,
    pub dispatched_rbm: AtomicU64,
    pub delivered_rcs: AtomicU64,
    pub read_rcs: AtomicU64,
    pub inbound_mo: AtomicU64,
    pub conversation_sessions_opened: AtomicU64,
    pub conversation_multi_turn: AtomicU64,
    pub conversation_active: AtomicU64,
    pub callback_queue: CallbackQueueMetrics,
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
    inflight: Arc<AtomicU64>,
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

    /// Returns the approximate count of active in-flight FSM messages owned by this worker.
    #[inline]
    pub fn inflight(&self) -> u64 {
        self.inflight.load(Ordering::Relaxed)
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
        let inflight = Arc::new(AtomicU64::new(0));

        let w_ring = Arc::clone(&ring);
        let w_notify = Arc::clone(&notify);
        let w_shutdown = Arc::clone(&shutdown);
        let w_inflight = Arc::clone(&inflight);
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
                    w_inflight,
                    w_metrics,
                )));
            })?;

        handles.push(WorkerHandle {
            id,
            ring,
            notify,
            shutdown,
            inflight,
            thread: Some(thread),
        });
    }

    Ok(handles)
}

const CONV_WINDOW_MS: u64 = 24 * 60 * 60 * 1000;
const DELIVERED_BLOOM_ITEMS: usize = 250_000;
const DELIVERED_BLOOM_ROTATE: Duration = Duration::from_secs(60);

#[inline]
fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

struct WorkerLocalState {
    fsm: HashMap<String, MessageEntry>,
    /// Compact 24h conversational window table (`xxh3_64(msisdn)` -> `expires_at_ms`).
    /// Separated from dispatch FSM so open sessions never block fallback/eviction.
    conversations: HashMap<u64, u64>,
    recent_delivered_primary: BloomFilter,
    recent_delivered_secondary: BloomFilter,
    recent_delivered_rotated: Instant,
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
    fn record_delivered_rcs(&mut self, msg_id: &str) {
        if self.recent_delivered_rotated.elapsed() >= DELIVERED_BLOOM_ROTATE {
            let fresh =
                BloomFilter::with_false_pos(0.001).expected_items(DELIVERED_BLOOM_ITEMS);
            self.recent_delivered_secondary =
                std::mem::replace(&mut self.recent_delivered_primary, fresh);
            self.recent_delivered_rotated = Instant::now();
        }
        let h = xxh3_64(msg_id.as_bytes());
        self.recent_delivered_primary.insert(&h);
    }

    #[inline]
    fn was_recently_delivered_rcs(&self, msg_id: &str) -> bool {
        let h = xxh3_64(msg_id.as_bytes());
        self.recent_delivered_primary.contains(&h)
            || self.recent_delivered_secondary.contains(&h)
    }

    #[inline]
    fn handle_user_message(&mut self, msisdn_hash: u64) {
        let now = now_epoch_ms();
        let expires_at = now.saturating_add(CONV_WINDOW_MS);
        self.metrics.inbound_mo.fetch_add(1, Ordering::Relaxed);
        if let Some(exp) = self.conversations.get_mut(&msisdn_hash) {
            if *exp > now {
                *exp = expires_at;
                self.metrics
                    .conversation_multi_turn
                    .fetch_add(1, Ordering::Relaxed);
                return;
            }
            *exp = expires_at;
            self.metrics
                .conversation_sessions_opened
                .fetch_add(1, Ordering::Relaxed);
            return;
        }
        self.conversations.insert(msisdn_hash, expires_at);
        self.metrics
            .conversation_sessions_opened
            .fetch_add(1, Ordering::Relaxed);
        self.metrics
            .conversation_active
            .fetch_add(1, Ordering::Relaxed);
    }

    fn prune_expired_conversations(&mut self) {
        if self.conversations.is_empty() {
            return;
        }
        let now = now_epoch_ms();
        let before = self.conversations.len();
        self.conversations.retain(|_, exp| *exp > now);
        let removed = before.saturating_sub(self.conversations.len());
        if removed > 0 {
            self.metrics
                .conversation_active
                .fetch_sub(removed as u64, Ordering::Relaxed);
        }
    }
    #[inline]
    fn emit_event(&self, msg_id: &str, msisdn: &str, channel: &'static str, status: &'static str) {
        if self.telemetry.is_enabled() {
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
        }
        if self.demo_bus.has_subscribers() {
            self.demo_bus
                .emit_if_demo(msg_id, msisdn, channel, status, None);
        }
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
        let need_tel = telemetry.is_enabled();
        let need_demo = self.demo_bus.has_subscribers();
        let msisdn_hash = if need_tel {
            xxh3_64(msisdn.as_bytes())
        } else {
            0
        };
        if need_tel {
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
        }
        if need_demo {
            self.demo_bus
                .emit_if_demo(&msg_id_owned, &msisdn, "SMS", "FALLBACK_SMS", Some(&sms_text));
        }

        if let Some(smpp) = self.smpp.as_ref().map(Arc::clone) {
            if entry.mark_sent_sms() {
                metrics.sent_sms.fetch_add(1, Ordering::Relaxed);
                if need_tel {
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
                }
                if need_demo {
                    self.demo_bus
                        .emit_if_demo(&msg_id_owned, &msisdn, "SMS", "SENT_SMS", Some(&sms_text));
                }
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
    inflight: Arc<AtomicU64>,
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
                        if tel.is_enabled() {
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
                        }
                        if bus.has_subscribers() {
                            // In smpp-mock, deliver_sm swaps source/destination so dlr.source is the phone MSISDN
                            bus.emit_if_demo(
                                "demo-dlr",
                                &dlr.source,
                                "SMS",
                                "DELIVERED_SMS",
                                Some(&dlr.text),
                            );
                        }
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
        conversations: HashMap::with_capacity(8192),
        recent_delivered_primary: BloomFilter::with_false_pos(0.001)
            .expected_items(DELIVERED_BLOOM_ITEMS),
        recent_delivered_secondary: BloomFilter::with_false_pos(0.001)
            .expected_items(DELIVERED_BLOOM_ITEMS),
        recent_delivered_rotated: Instant::now(),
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
        wal_ack: Option<oneshot::Sender<Result<(), ()>>>,
        batch_ack: Option<Arc<BatchAck>>,
    }

    struct BatchAck {
        remaining: AtomicU64,
        failed: AtomicBool,
        tx: std::sync::Mutex<Option<oneshot::Sender<Result<(), ()>>>>,
    }

    impl BatchAck {
        fn new(count: usize, tx: oneshot::Sender<Result<(), ()>>) -> Arc<Self> {
            Arc::new(Self {
                remaining: AtomicU64::new(count as u64),
                failed: AtomicBool::new(false),
                tx: std::sync::Mutex::new(Some(tx)),
            })
        }

        #[inline]
        fn complete(&self, ok: bool) {
            if !ok {
                self.failed.store(true, Ordering::Release);
            }
            if self.remaining.fetch_sub(1, Ordering::AcqRel) == 1 {
                if let Some(tx) = self.tx.lock().unwrap().take() {
                    let res = if self.failed.load(Ordering::Acquire) {
                        Err(())
                    } else {
                        Ok(())
                    };
                    let _ = tx.send(res);
                }
            }
        }
    }

    let mut send_batch: Vec<PendingSend> = Vec::with_capacity(4096);
    let mut expired_ids: Vec<String> = Vec::with_capacity(256);
    let mut dlq_ready = Vec::with_capacity(64);
    let mut tick_interval = tokio::time::interval(Duration::from_millis(100));
    tick_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut ticks: u64 = 0;

    loop {
        while send_batch.len() < 4096 {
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
                        wal_ack: Some(wal_ack),
                        batch_ack: None,
                    });
                }
                Some(WorkerCommand::SendBatch { items, wal_ack }) => {
                    if items.is_empty() {
                        let _ = wal_ack.send(Ok(()));
                        continue;
                    }
                    let ack = BatchAck::new(items.len(), wal_ack);
                    for item in items {
                        send_batch.push(PendingSend {
                            msg_id: item.msg_id,
                            msisdn: item.msisdn,
                            payload: item.payload,
                            wal_ack: None,
                            batch_ack: Some(Arc::clone(&ack)),
                        });
                    }
                }
                Some(WorkerCommand::UserMessage {
                    msisdn_hash,
                    enqueued_at,
                }) => {
                    metrics
                        .callback_queue
                        .record(enqueued_at.elapsed().as_micros() as u64);
                    local_state.borrow_mut().handle_user_message(msisdn_hash);
                }
                Some(WorkerCommand::RbmWebhook {
                    msg_id,
                    event,
                    enqueued_at,
                }) => {
                    metrics
                        .callback_queue
                        .record(enqueued_at.elapsed().as_micros() as u64);
                    let mut st = local_state.borrow_mut();
                    let (outcome, is_delivered) = if let Some(entry) = st.fsm.get_mut(&msg_id) {
                        match event {
                            RbmWebhookEvent::Delivered => (entry.on_rcs_delivered(), true),
                            RbmWebhookEvent::Read => (entry.on_rcs_read(), false),
                            RbmWebhookEvent::UserMessage => {
                                let h = xxh3_64(entry.msisdn.as_bytes());
                                st.handle_user_message(h);
                                continue;
                            }
                        }
                    } else if event == RbmWebhookEvent::Read
                        && st.was_recently_delivered_rcs(&msg_id)
                    {
                        st.metrics.read_rcs.fetch_add(1, Ordering::Relaxed);
                        continue;
                    } else {
                        (WebhookOutcome::Discarded, true)
                    };

                    match outcome {
                        WebhookOutcome::Accepted(maybe_timer) => {
                            if let Some(h) = maybe_timer {
                                st.wheel.cancel(h);
                            }
                            let need_emit =
                                st.telemetry.is_enabled() || st.demo_bus.has_subscribers();
                            if need_emit {
                                let msisdn_copy = st
                                    .fsm
                                    .get(&msg_id)
                                    .map(|e| e.msisdn.clone())
                                    .unwrap_or_default();
                                if is_delivered {
                                    st.metrics.delivered_rcs.fetch_add(1, Ordering::Relaxed);
                                    st.emit_event(&msg_id, &msisdn_copy, "RCS", "DELIVERED_RCS");
                                    if !msg_id.starts_with("demo-") {
                                        st.record_delivered_rcs(&msg_id);
                                        st.fsm.remove(&msg_id);
                                    }
                                } else {
                                    st.metrics.read_rcs.fetch_add(1, Ordering::Relaxed);
                                    st.emit_event(&msg_id, &msisdn_copy, "RCS", "READ_RCS");
                                    st.fsm.remove(&msg_id);
                                }
                            } else if is_delivered {
                                st.metrics.delivered_rcs.fetch_add(1, Ordering::Relaxed);
                                if !msg_id.starts_with("demo-") {
                                    st.record_delivered_rcs(&msg_id);
                                    st.fsm.remove(&msg_id);
                                }
                            } else {
                                st.metrics.read_rcs.fetch_add(1, Ordering::Relaxed);
                                st.fsm.remove(&msg_id);
                            }
                        }
                        WebhookOutcome::Discarded => {
                            st.metrics.late_rcs_discarded.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    inflight.store(st.fsm.len() as u64, Ordering::Relaxed);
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
                    inflight.store(st.fsm.len() as u64, Ordering::Relaxed);
                    ticks = ticks.wrapping_add(1);
                    if ticks % 100 == 0 {
                        st.prune_expired_conversations();
                    }
                }
            }
            continue;
        }

        let mut max_seq = 0u64;
        let mut wal_ok = true;
        for item in &send_batch {
            match wal.enqueue_bytes(item.payload.clone()) {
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
            let inf = Arc::clone(&inflight);
            let st_rc = Rc::clone(&local_state);
            let committed_batch = std::mem::replace(&mut send_batch, Vec::with_capacity(4096));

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
                    batch_ack,
                } in committed_batch
                {
                    if commit_ok {
                        m.accepted.fetch_add(1, Ordering::Relaxed);
                        if let Some(tx) = wal_ack {
                            let _ = tx.send(Ok(()));
                        }
                        if let Some(ba) = batch_ack {
                            ba.complete(true);
                        }

                        {
                            let mut st = st_rc.borrow_mut();
                            st.emit_event(&msg_id, &msisdn, "RCS", "QUEUED");
                            st.fsm.insert(
                                msg_id.clone(),
                                MessageEntry::new(msisdn.clone(), payload.clone()),
                            );
                            inf.store(st.fsm.len() as u64, Ordering::Relaxed);
                        }

                        let pool = Arc::clone(&rbm_pool);
                        let m_rbm = Arc::clone(&m);
                        let inf_rbm = Arc::clone(&inf);
                        let st_inner = Rc::clone(&st_rc);
                        tokio::task::spawn_local(async move {
                            match pool.dispatch(&msg_id, payload.clone()).await {
                                Ok(RbmOutcome::Accepted) => {
                                    m_rbm.dispatched_rbm.fetch_add(1, Ordering::Relaxed);
                                    let mut st = st_inner.borrow_mut();
                                    let timeout = st.rcs_timeout;
                                    let need_emit =
                                        st.telemetry.is_enabled() || st.demo_bus.has_subscribers();
                                    let is_queued = st
                                        .fsm
                                        .get(&msg_id)
                                        .is_some_and(|e| e.state == MessageState::Queued);
                                    if is_queued {
                                        let handle = st.wheel.schedule(timeout, msg_id.clone());
                                        if need_emit {
                                            let msisdn_val = if let Some(e) = st.fsm.get_mut(&msg_id) {
                                                e.mark_sent_rcs(handle);
                                                e.msisdn.clone()
                                            } else {
                                                String::new()
                                            };
                                            st.emit_event(&msg_id, &msisdn_val, "RCS", "SENT_RCS");
                                        } else if let Some(e) = st.fsm.get_mut(&msg_id) {
                                            e.mark_sent_rcs(handle);
                                        }
                                    }
                                }
                                Ok(RbmOutcome::NoRcs) => {
                                    let mut st = st_inner.borrow_mut();
                                    st.trigger_fallback(&msg_id);
                                    inf_rbm.store(st.fsm.len() as u64, Ordering::Relaxed);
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
                        if let Some(tx) = wal_ack {
                            let _ = tx.send(Err(()));
                        }
                        if let Some(ba) = batch_ack {
                            ba.complete(false);
                        }
                    }
                }
            });
        } else {
            for item in send_batch.drain(..) {
                metrics.wal_errors.fetch_add(1, Ordering::Relaxed);
                if let Some(tx) = item.wal_ack {
                    let _ = tx.send(Err(()));
                }
                if let Some(ba) = item.batch_ack {
                    ba.complete(false);
                }
            }
        }
    }
}
