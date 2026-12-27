//! Pinned Thread-per-Core worker executing a dedicated `current_thread` Tokio
//! runtime, WAL shard, TimingWheel, FSM, DLQ, HTTP/2 RBM pool, and SMPP 3.4 client.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::ops::{Deref, DerefMut};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use core_affinity::CoreId;
use fastbloom::BloomFilter;
use hdrhistogram::Histogram;
use smpp_client::SmppClient;
use timing_wheel::TimingWheel;
use tokio::sync::{oneshot, watch, Notify, Semaphore};
use wal::{
    encode_completed, encode_pending_with_idem, has_any_segments, PendingWalRecord, WalConfig,
    WalReader, WalWriter, DEFAULT_MAX_REPLAY_IDEM_HASHES,
};
use xxhash_rust::xxh3::xxh3_64;

use crate::billing::{BillingTracker, BillingType};
use crate::callback_dispatcher::{ClientCallbackDispatcher, ClientCallbackJob, WebhookTarget};
use crate::capability_cache::NegativeCapabilityCache;
use crate::conversation_router::{ConversationRouter, OutboundContext, MAX_HISTORY_PER_MSISDN};
use crate::demo::DemoEventBus;
use crate::dlq::{DeadLetterQueue, DlqItem};
use crate::fallback::{self, FallbackChannel, FallbackPolicy, MultichannelFallbackDispatcher};
use crate::fsm::{
    rcs_payload_to_sms_text, MessageEntry, MessageState, TenantInflightPermit, WebhookOutcome,
};
use crate::idempotency::RotatingIdempotencyFilter;
use crate::oauth::OAuthTokenManager;
use crate::phone::{self, OptOutRegistry};
use crate::rbm_pool::{RbmClientPool, RbmEndpoint, RbmOutcome};
use crate::ring::LockFreeRingBuffer;
use crate::routing::{FxBuildHasher, FxHashMap, IdentityBuildHasher, U64Map};
use crate::sms_encoding::encode_sms_segments;
use crate::telemetry::{TelemetryCollector, TelemetryEvent};

/// Webhook event types emitted by RBM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RbmWebhookEvent {
    Delivered,
    Read,
    UserMessage,
}

/// Optional metadata attached to rich or multi-tenant outbound messages.
/// Zero overhead when omitted on simple benchmark payloads.
#[derive(Debug, Clone)]
pub struct SendMessageMeta {
    pub account_id: String,
    pub agent_id: String,
    pub agent_gw_id: String,
    pub campaign_id: String,
    pub ext_id: Option<String>,
    pub webhook: Option<WebhookTarget>,
    pub fallback_policy: Option<FallbackPolicy>,
    pub billing_type: BillingType,
    pub agent_enabled_fallback: bool,
    pub sms_sender_id: Option<String>,
    pub is_plain_text: bool,
    pub text_len: usize,
    pub transliterate_sms: bool,
}

/// Single message item inside a batched worker command.
pub struct BatchMessage {
    pub msg_id: String,
    pub msisdn: String,
    pub payload: Bytes,
    pub meta: Option<Box<SendMessageMeta>>,
    pub idem_hash: Option<u128>,
    pub tenant_permit: Option<TenantInflightPermit>,
}

/// 64-byte cache-line padded wrapper eliminating MESI false sharing on hot atomic counters.
#[repr(align(64))]
#[derive(Debug, Default)]
pub struct CachePadded<T>(pub T);

impl<T> Deref for CachePadded<T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T> DerefMut for CachePadded<T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

static ENGINE_EPOCH: OnceLock<Instant> = OnceLock::new();

/// Compact 32-bit monotonic microsecond timestamp relative to engine boot (wraps every ~71.5 min).
/// Keeps [`WorkerCommand`] ring slots strictly inside a single 64-byte CPU cache line.
#[inline]
pub fn monotonic_now_us() -> u32 {
    let epoch = ENGINE_EPOCH.get_or_init(Instant::now);
    epoch.elapsed().as_micros() as u32
}

/// Computes elapsed microseconds since `enqueued_us` with wrap-safe subtraction.
#[inline]
pub fn elapsed_since_us(enqueued_us: u32) -> u64 {
    monotonic_now_us().wrapping_sub(enqueued_us) as u64
}

/// Boxed payload for [`WorkerCommand::SendMessage`] so the enum stays <= 56 bytes
/// and `Slot<WorkerCommand>` fits in an exact 64-byte CPU cache line.
pub struct SendMessageCmd {
    pub msg_id: String,
    pub msisdn: String,
    pub payload: Bytes,
    pub meta: Option<Box<SendMessageMeta>>,
    pub idem_hash: Option<u128>,
    pub tenant_permit: Option<TenantInflightPermit>,
    pub wal_ack: oneshot::Sender<Result<(), ()>>,
}

/// Boxed optional text/agent payload for [`WorkerCommand::UserMessage`] (zero alloc when absent).
pub struct UserMessagePayload {
    pub text: Option<String>,
    pub agent_id: Option<String>,
}

/// Action button click event payload (boxed inside [`WorkerCommand`] to keep ring slots small).
pub struct ClickCommand {
    pub msg_id: String,
    pub msisdn_hash: u64,
    pub button_type: String,
    pub label: String,
    pub enqueued_us: u32,
}

/// Commands routed to a pinned worker via its dual-priority lock-free ring buffers.
///
/// Strictly sized `<= 56` bytes so each [`LockFreeRingBuffer`] slot fits inside an exact
/// 64-byte CPU cache line (verified by compile-time assertion).
pub enum WorkerCommand {
    SendMessage(Box<SendMessageCmd>),
    SendBatch {
        items: Vec<BatchMessage>,
        wal_ack: oneshot::Sender<Result<(), ()>>,
    },
    RbmWebhook {
        msg_id: String,
        event: RbmWebhookEvent,
        enqueued_us: u32,
    },
    /// Customer inbound MO message (`USER_MESSAGE`). Zero allocation when `payload` is `None`.
    UserMessage {
        msisdn_hash: u64,
        enqueued_us: u32,
        payload: Option<Box<UserMessagePayload>>,
    },
    /// Action button click event reported by RBM.
    Click(Box<ClickCommand>),
    /// Message TTL revoked by the RBM gateway before delivery.
    TtlExpired {
        msg_id: String,
        enqueued_us: u32,
    },
}

// Compile-time guarantee: every ring buffer slot for `WorkerCommand` is an exact 64-byte cache line!
const _: () = assert!(crate::ring::slot_size::<WorkerCommand>() == 64);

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
/// High-frequency hot counters are 64-byte cache-line padded to eliminate MESI false sharing
/// between edge HTTP threads and pinned worker threads.
#[derive(Default)]
pub struct EngineMetrics {
    pub accepted: CachePadded<AtomicU64>,
    pub dispatched_rbm: CachePadded<AtomicU64>,
    pub delivered_rcs: CachePadded<AtomicU64>,
    pub read_rcs: CachePadded<AtomicU64>,
    pub inbound_mo: CachePadded<AtomicU64>,
    pub conversation_sessions_opened: AtomicU64,
    pub conversation_multi_turn: AtomicU64,
    pub conversation_active: AtomicU64,
    pub callback_queue: CallbackQueueMetrics,
    pub fallback_sms: CachePadded<AtomicU64>,
    pub sent_sms: CachePadded<AtomicU64>,
    pub delivered_sms: CachePadded<AtomicU64>,
    pub late_rcs_discarded: AtomicU64,
    pub hmac_invalid: AtomicU64,
    pub dlq_enqueued: AtomicU64,
    pub dlq_pending: AtomicU64,
    pub failed: AtomicU64,
    pub duplicate_deliveries: AtomicU64,
    pub rbm_errors: AtomicU64,
    pub ring_full: CachePadded<AtomicU64>,
    pub wal_errors: AtomicU64,
    pub duplicate_idempotency: AtomicU64,
    pub rate_limited: CachePadded<AtomicU64>,
    pub high_prio_processed: CachePadded<AtomicU64>,
    pub wal_replayed: AtomicU64,
    pub clicks: AtomicU64,
    pub optout_blocked: AtomicU64,
    pub optout_auto: AtomicU64,
    pub rbm_revokes_sent: AtomicU64,
    pub neg_cap_cache_hits: AtomicU64,
    pub sms_multipart_segments: AtomicU64,
    pub sms_failed: AtomicU64,
    pub insufficient_credits: AtomicU64,
    pub tenant_inflight_limited: AtomicU64,
    pub oidc_auth_ok: AtomicU64,
    pub oidc_auth_failed: AtomicU64,
}

/// Handle used by the HTTP/2 edge server to push commands into a worker's
/// dual-priority lock-free ring buffers with Dekker-fenced lazy wakeup.
pub struct WorkerHandle {
    pub id: usize,
    high_ring: Arc<LockFreeRingBuffer<WorkerCommand>>,
    low_ring: Arc<LockFreeRingBuffer<WorkerCommand>>,
    notify: Arc<Notify>,
    parked: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
    inflight: Arc<AtomicU64>,
    wal_handle: Arc<OnceLock<Arc<WalWriter>>>,
    thread: Option<JoinHandle<()>>,
}

impl WorkerHandle {
    #[inline]
    fn wake_if_parked(&self) {
        // Dekker pair with consumer's `parked.store(true, SeqCst)` + `is_empty()` check:
        // skips >99% of `Notify::notify_one()` mutex/atomic operations when worker is active.
        std::sync::atomic::fence(Ordering::SeqCst);
        if self.parked.load(Ordering::Acquire) {
            self.notify.notify_one();
        }
    }

    /// Attempts to enqueue a high-priority command (webhooks, MO, clicks, TTL revocations, priority sends).
    #[inline]
    pub fn try_enqueue_high(&self, cmd: WorkerCommand) -> Result<(), WorkerCommand> {
        self.high_ring.try_push(cmd)?;
        self.wake_if_parked();
        Ok(())
    }

    /// Attempts to enqueue a standard-priority command into this worker's low-priority ring buffer.
    #[inline]
    pub fn try_enqueue(&self, cmd: WorkerCommand) -> Result<(), WorkerCommand> {
        self.low_ring.try_push(cmd)?;
        self.wake_if_parked();
        Ok(())
    }

    /// Returns the approximate count of active in-flight FSM messages owned by this worker.
    #[inline]
    pub fn inflight(&self) -> u64 {
        self.inflight.load(Ordering::Relaxed)
    }

    /// Returns a lock-free snapshot of this worker's WAL statistics (zeroed until WAL opens).
    #[inline]
    pub fn wal_stats(&self) -> wal::WalStats {
        self.wal_handle
            .get()
            .map(|w| w.stats())
            .unwrap_or_default()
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
#[derive(Clone)]
pub struct WorkerConfig {
    pub ring_capacity: usize,
    pub wal_dir: PathBuf,
    pub wal_config: WalConfig,
    pub rbm_addr: SocketAddr,
    pub rbm_endpoint: Option<RbmEndpoint>,
    pub rbm_pool_size: usize,
    pub oauth: Option<Arc<OAuthTokenManager>>,
    pub smpp_addr: Option<SocketAddr>,
    pub rcs_timeout: Duration,
    pub telemetry: Option<Arc<TelemetryCollector>>,
    pub demo_bus: Option<DemoEventBus>,
    pub optouts: Option<Arc<OptOutRegistry>>,
    pub callback_dispatcher: Option<Arc<ClientCallbackDispatcher>>,
    pub fallback_dispatcher: Option<Arc<MultichannelFallbackDispatcher>>,
    pub billing: Option<Arc<BillingTracker>>,
    pub wal_replay: bool,
    pub capability_cache: Option<Arc<NegativeCapabilityCache>>,
    pub idempotency: Option<Arc<RotatingIdempotencyFilter>>,
    pub server_ready: Option<watch::Receiver<bool>>,
    pub wal_replay_remaining: Option<Arc<AtomicU64>>,
    /// Per-worker SMPP readiness bitmask: worker `id` sets bit `1u64 << id` when bound.
    pub smpp_connected_mask: Option<Arc<AtomicU64>>,
    pub tenant_inflight: Option<Arc<dashmap::DashMap<String, Arc<AtomicU64>>>>,
}

/// Spawns `num_workers` OS threads, pinning them to dedicated cores when spare cores exist
/// for the edge runtime and letting the OS scheduler balance cleanly on <= 2 vCPU hosts.
pub fn spawn_workers(
    num_workers: usize,
    config: &WorkerConfig,
    metrics: Arc<EngineMetrics>,
) -> anyhow::Result<Vec<WorkerHandle>> {
    let available_cores = core_affinity::get_core_ids().unwrap_or_default();
    let num_cores = available_cores.len();
    // Only hard-pin workers when dedicated cores exist beyond the edge runtime threads;
    // on constrained 2-vCPU hosts, hard-pinning causes severe edge-vs-worker CFS starvation.
    let should_pin = num_cores > 0 && num_workers < num_cores;
    let low_cap = config.ring_capacity.max(64).next_power_of_two();
    let high_cap = config.ring_capacity.clamp(64, 4_096).next_power_of_two();
    let mut handles = Vec::with_capacity(num_workers);

    for id in 0..num_workers {
        let core_id: Option<CoreId> = if should_pin {
            Some(available_cores[id % num_cores])
        } else {
            None
        };

        let high_ring = Arc::new(LockFreeRingBuffer::with_capacity(high_cap));
        let low_ring = Arc::new(LockFreeRingBuffer::with_capacity(low_cap));
        let notify = Arc::new(Notify::new());
        let parked = Arc::new(AtomicBool::new(false));
        let shutdown = Arc::new(AtomicBool::new(false));
        let inflight = Arc::new(AtomicU64::new(0));
        let wal_handle = Arc::new(OnceLock::new());

        let w_high_ring = Arc::clone(&high_ring);
        let w_low_ring = Arc::clone(&low_ring);
        let w_notify = Arc::clone(&notify);
        let w_parked = Arc::clone(&parked);
        let w_shutdown = Arc::clone(&shutdown);
        let w_inflight = Arc::clone(&inflight);
        let w_wal_handle = Arc::clone(&wal_handle);
        let w_metrics = Arc::clone(&metrics);
        let w_config = config.clone();

        let thread = thread::Builder::new()
            .name(format!("engine-worker-{id}"))
            .spawn(move || {
                if let Some(cid) = core_id {
                    let pinned = core_affinity::set_for_current(cid);
                    tracing::info!(worker = id, core = cid.id, pinned, "worker thread started");
                } else {
                    tracing::info!(
                        worker = id,
                        cores = num_cores,
                        "worker thread started (OS CFS balanced)"
                    );
                }

                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("failed to build current_thread tokio runtime");

                let local = tokio::task::LocalSet::new();
                rt.block_on(local.run_until(run_worker_loop(
                    id,
                    num_workers,
                    w_config,
                    w_high_ring,
                    w_low_ring,
                    w_notify,
                    w_parked,
                    w_shutdown,
                    w_inflight,
                    w_wal_handle,
                    w_metrics,
                )));
            })?;

        handles.push(WorkerHandle {
            id,
            high_ring,
            low_ring,
            notify,
            parked,
            shutdown,
            inflight,
            wal_handle,
            thread: Some(thread),
        });
    }

    Ok(handles)
}

const CONV_WINDOW_MS: u64 = 24 * 60 * 60 * 1000;
const DELIVERED_BLOOM_ITEMS: usize = 250_000;
const DELIVERED_BLOOM_ROTATE: Duration = Duration::from_secs(60);
const MAX_TRACKED_META_TOTAL: usize = 100_000;
const MAX_CONVERSATIONS_TOTAL: usize = 250_000;
const MAX_ROUTER_NUMBERS_TOTAL: usize = 50_000;
const MSG_META_POST_DELIVERED_TTL_MS: u64 = 10 * 60 * 1000;
const SMS_DLR_TTL: Duration = Duration::from_secs(24 * 60 * 60);
const SMS_MAX_RETRIES: u32 = 3;
const MAX_DRAIN_PER_ITER: usize = 256;
const BATCH_POOL_MAX: usize = 8;

struct TrackedMeta {
    meta: Box<SendMessageMeta>,
    delivered_at_ms: Option<u64>,
}

#[inline]
fn billing_type_label(bt: BillingType) -> &'static str {
    match bt {
        BillingType::Basic => "basic",
        BillingType::Single => "single",
        BillingType::Session => "session",
    }
}

struct SmsDlrContext {
    msg_id: String,
    msisdn: String,
    campaign_id: Arc<str>,
    client_id: Arc<str>,
    billing_type: &'static str,
    ext_id: Option<String>,
    webhook: Option<WebhookTarget>,
    sent_at: Instant,
}

struct SmppFallbackJob {
    smpp: Arc<SmppClient>,
    msg_id: String,
    msisdn: String,
    sender_id: String,
    sms_text: String,
    segments: Vec<crate::sms_encoding::SmsSegment>,
    meta: Option<SendMessageMeta>,
    msisdn_hash: u64,
}

#[inline]
fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

struct WorkerLocalState {
    fsm: FxHashMap<String, MessageEntry>,
    /// Bounded per-message metadata (only populated when `meta.is_some()`), with FIFO + post-DELIVERED TTL eviction.
    msg_meta: FxHashMap<String, TrackedMeta>,
    msg_meta_order: VecDeque<String>,
    max_tracked_meta: usize,
    /// Bounded 24h conversational window table (`xxh3_64(msisdn)` -> `expires_at_ms`).
    /// Separated from dispatch FSM so open sessions never block fallback/eviction.
    conversations: U64Map<u64>,
    conversations_order: VecDeque<u64>,
    max_conversations: usize,
    /// Thread-local conversation ownership table for multi-tenant inbound routing.
    conversation_router: ConversationRouter,
    /// Bounded reverse index (`xxh3_64(msisdn)` -> `msisdn`), populated only when `meta.is_some()`.
    msisdn_by_hash: U64Map<String>,
    msisdn_order: VecDeque<u64>,
    /// Bounded correlation map (`smsc_msg_id` -> `SmsDlrContext`) for SMPP Delivery Receipts.
    sms_dlr_map: FxHashMap<String, SmsDlrContext>,
    sms_dlr_order: VecDeque<String>,
    recent_delivered_primary: BloomFilter,
    recent_delivered_secondary: BloomFilter,
    recent_delivered_rotated: Instant,
    delivered_since_check: u64,
    now_ms: u64,
    wheel: TimingWheel<String>,
    dlq: DeadLetterQueue,
    metrics: Arc<EngineMetrics>,
    smpp: Option<Arc<SmppClient>>,
    telemetry: Arc<TelemetryCollector>,
    demo_bus: DemoEventBus,
    optouts: Arc<OptOutRegistry>,
    callback_dispatcher: Arc<ClientCallbackDispatcher>,
    fallback_dispatcher: Arc<MultichannelFallbackDispatcher>,
    billing: Arc<BillingTracker>,
    capability_cache: Arc<NegativeCapabilityCache>,
    sms_ref_counter: u8,
    wal: Arc<WalWriter>,
    wal_replay: bool,
    rcs_timeout: Duration,
    default_campaign: Arc<str>,
    default_client: Arc<str>,
}

impl WorkerLocalState {
    #[inline]
    fn insert_msg_meta(&mut self, msg_id: String, meta: Box<SendMessageMeta>) {
        if let Some(existing) = self.msg_meta.get_mut(&msg_id) {
            existing.meta = meta;
            existing.delivered_at_ms = None;
            return;
        }
        while self.msg_meta.len() >= self.max_tracked_meta {
            let Some(oldest) = self.msg_meta_order.pop_front() else {
                break;
            };
            self.msg_meta.remove(&oldest);
        }
        self.msg_meta_order.push_back(msg_id.clone());
        self.msg_meta.insert(
            msg_id,
            TrackedMeta {
                meta,
                delivered_at_ms: None,
            },
        );
    }

    #[inline]
    fn get_msg_meta(&self, msg_id: &str) -> Option<&SendMessageMeta> {
        self.msg_meta.get(msg_id).map(|t| t.meta.as_ref())
    }

    #[inline]
    fn remove_msg_meta(&mut self, msg_id: &str) -> Option<Box<SendMessageMeta>> {
        self.msg_meta.remove(msg_id).map(|t| t.meta)
    }

    #[inline]
    fn mark_msg_meta_delivered(&mut self, msg_id: &str) {
        if let Some(tracked) = self.msg_meta.get_mut(msg_id) {
            tracked.delivered_at_ms = Some(self.now_ms);
        }
    }

    fn prune_expired_msg_meta(&mut self) {
        if self.msg_meta.is_empty() {
            self.msg_meta_order.clear();
            return;
        }
        let now = self.now_ms;
        self.msg_meta.retain(|_, t| {
            t.delivered_at_ms
                .is_none_or(|ts| now.saturating_sub(ts) < MSG_META_POST_DELIVERED_TTL_MS)
        });
        if self.msg_meta_order.len() > self.msg_meta.len().saturating_mul(2).max(1024) {
            let map = &self.msg_meta;
            self.msg_meta_order.retain(|k| map.contains_key(k));
        }
    }

    #[inline]
    fn insert_msisdn_reverse(&mut self, hash: u64, msisdn: String) {
        if self.msisdn_by_hash.contains_key(&hash) {
            return;
        }
        while self.msisdn_by_hash.len() >= self.max_tracked_meta {
            let Some(oldest) = self.msisdn_order.pop_front() else {
                break;
            };
            self.msisdn_by_hash.remove(&oldest);
        }
        self.msisdn_order.push_back(hash);
        self.msisdn_by_hash.insert(hash, msisdn);
    }

    #[inline]
    fn insert_sms_dlr_context(&mut self, smsc_msg_id: String, ctx: SmsDlrContext) {
        if smsc_msg_id.is_empty() {
            return;
        }
        while self.sms_dlr_map.len() >= self.max_tracked_meta {
            let Some(oldest) = self.sms_dlr_order.pop_front() else {
                break;
            };
            self.sms_dlr_map.remove(&oldest);
        }
        self.sms_dlr_order.push_back(smsc_msg_id.clone());
        self.sms_dlr_map.insert(smsc_msg_id, ctx);
    }

    fn prune_expired_sms_dlrs(&mut self) {
        if self.sms_dlr_map.is_empty() {
            self.sms_dlr_order.clear();
            return;
        }
        self.sms_dlr_map
            .retain(|_, ctx| ctx.sent_at.elapsed() < SMS_DLR_TTL);
        if self.sms_dlr_order.len() > self.sms_dlr_map.len().saturating_mul(2).max(1024) {
            let map = &self.sms_dlr_map;
            self.sms_dlr_order.retain(|k| map.contains_key(k));
        }
    }

    #[inline]
    fn push_dlq(
        &mut self,
        msg_id: String,
        msisdn: String,
        payload: Bytes,
        attempt: u32,
        min_delay: Option<Duration>,
        archive_on_exhaust: bool,
    ) -> bool {
        let scheduled = self.dlq.push_with_options(
            msg_id,
            msisdn,
            payload,
            attempt,
            min_delay,
            archive_on_exhaust,
        );
        if scheduled {
            self.metrics.dlq_pending.fetch_add(1, Ordering::Relaxed);
        }
        scheduled
    }

    #[inline]
    fn pop_dlq_ready(&mut self, out: &mut Vec<DlqItem>) {
        let before = out.len();
        self.dlq.pop_ready(out);
        let popped = (out.len() - before) as u64;
        if popped > 0 {
            self.metrics
                .dlq_pending
                .fetch_sub(popped, Ordering::Relaxed);
        }
    }

    fn fail_message(
        &mut self,
        msg_id: &str,
        msisdn: &str,
        error_code: Option<u16>,
        error_message: Option<&str>,
    ) {
        if let Some(mut entry) = self.fsm.remove(msg_id) {
            if let Some(h) = entry.mark_failed() {
                self.wheel.cancel(h);
            }
        }
        self.emit_event(msg_id, msisdn, "RCS", "FAILED");
        self.metrics.failed.fetch_add(1, Ordering::Relaxed);
        if let Some(meta) = self.remove_msg_meta(msg_id) {
            if let Some(ref wh) = meta.webhook {
                self.emit_client_callback(
                    wh,
                    "event",
                    msg_id,
                    msisdn,
                    "failed",
                    meta.ext_id.clone(),
                    None,
                    error_code,
                    error_message.map(str::to_string),
                );
            }
        }
        self.mark_wal_completed(msg_id);
    }
    #[inline]
    fn mark_wal_completed(&self, msg_id: &str) {
        if self.wal_replay {
            let _ = self.wal.try_enqueue_bytes(encode_completed(msg_id));
        }
    }

    #[inline]
    #[allow(clippy::too_many_arguments)]
    fn emit_client_callback(
        &self,
        target: &WebhookTarget,
        callback_type: &'static str,
        msg_id: &str,
        msisdn: &str,
        event_name: &str,
        ext_id: Option<String>,
        data: Option<String>,
        error_code: Option<u16>,
        error_message: Option<String>,
    ) {
        self.callback_dispatcher.enqueue(ClientCallbackJob {
            target: target.clone(),
            callback_type,
            message_id: msg_id.to_string(),
            msisdn: msisdn.to_string(),
            event_name: event_name.to_string(),
            ext_id,
            error_code,
            error_message,
            data,
            timestamp_ms: now_epoch_ms(),
        });
    }

    #[inline]
    fn record_delivered_rcs(&mut self, msg_id: &str) {
        self.delivered_since_check = self.delivered_since_check.wrapping_add(1);
        if (self.delivered_since_check & 1023) == 0
            && self.recent_delivered_rotated.elapsed() >= DELIVERED_BLOOM_ROTATE
        {
            // Zero-allocation Bloom rotation: clear & swap existing bitmaps instead of allocating ~450KB.
            self.recent_delivered_secondary.clear();
            std::mem::swap(
                &mut self.recent_delivered_primary,
                &mut self.recent_delivered_secondary,
            );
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

    /// Updates the 24h conversational window for `msisdn_hash` and returns `true`
    /// when a new session is opened (or an expired session is re-opened).
    #[inline]
    fn handle_user_message(&mut self, msisdn_hash: u64) -> bool {
        let now = self.now_ms;
        let expires_at = now.saturating_add(CONV_WINDOW_MS);
        self.metrics.inbound_mo.fetch_add(1, Ordering::Relaxed);
        if let Some(exp) = self.conversations.get_mut(&msisdn_hash) {
            if *exp > now {
                *exp = expires_at;
                self.metrics
                    .conversation_multi_turn
                    .fetch_add(1, Ordering::Relaxed);
                return false;
            }
            *exp = expires_at;
            self.metrics
                .conversation_sessions_opened
                .fetch_add(1, Ordering::Relaxed);
            return true;
        }
        if self.conversations.len() >= self.max_conversations {
            self.prune_expired_conversations();
            while self.conversations.len() >= self.max_conversations {
                let Some(oldest) = self.conversations_order.pop_front() else {
                    break;
                };
                if self.conversations.remove(&oldest).is_some() {
                    self.metrics
                        .conversation_active
                        .fetch_sub(1, Ordering::Relaxed);
                }
            }
        }
        self.conversations_order.push_back(msisdn_hash);
        self.conversations.insert(msisdn_hash, expires_at);
        self.metrics
            .conversation_sessions_opened
            .fetch_add(1, Ordering::Relaxed);
        self.metrics
            .conversation_active
            .fetch_add(1, Ordering::Relaxed);
        true
    }

    fn prune_expired_conversations(&mut self) {
        if self.conversations.is_empty() {
            self.conversations_order.clear();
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
        if self.conversations_order.len() > self.conversations.len().saturating_mul(2).max(1024) {
            let map = &self.conversations;
            self.conversations_order.retain(|k| map.contains_key(k));
        }
    }
    #[inline]
    fn emit_event(&self, msg_id: &str, msisdn: &str, channel: &'static str, status: &'static str) {
        self.emit_event_with_label(msg_id, msisdn, channel, status, "");
    }

    #[inline]
    fn emit_event_with_label(
        &self,
        msg_id: &str,
        msisdn: &str,
        channel: &'static str,
        status: &'static str,
        button_label: &str,
    ) {
        if self.telemetry.is_enabled() {
            let (campaign_id, client_id, billing_type) = match self.get_msg_meta(msg_id) {
                Some(m) => (
                    Arc::<str>::from(m.campaign_id.as_str()),
                    Arc::<str>::from(m.account_id.as_str()),
                    billing_type_label(m.billing_type),
                ),
                None => (
                    Arc::clone(&self.default_campaign),
                    Arc::clone(&self.default_client),
                    "single",
                ),
            };
            let latency_us = self
                .fsm
                .get(msg_id)
                .map(|e| e.created_at.elapsed().as_micros().clamp(1, u32::MAX as u128) as u32)
                .unwrap_or(1);
            self.telemetry.emit(TelemetryEvent {
                message_id: msg_id.to_string(),
                campaign_id,
                client_id,
                msisdn_hash: xxh3_64(msisdn.as_bytes()),
                channel,
                status,
                billing_type,
                button_label: button_label.to_string(),
                latency_us,
                timestamp_ms: TelemetryEvent::now_ms(),
            });
        }
        if self.demo_bus.has_subscribers() {
            self.demo_bus
                .emit_if_demo(msg_id, msisdn, channel, status, None);
        }
    }

    #[must_use]
    fn trigger_fallback(&mut self, msg_id: &str) -> Option<SmppFallbackJob> {
        let (msisdn, payload, maybe_timer) = {
            let Some(entry) = self.fsm.get_mut(msg_id) else {
                return None;
            };

            // Invariant check: never fallback if RCS already confirmed
            if matches!(entry.state, MessageState::DeliveredRcs | MessageState::ReadRcs) {
                self.metrics.duplicate_deliveries.fetch_add(1, Ordering::Relaxed);
                return None;
            }

            let Some(timer) = entry.trigger_fallback() else {
                return None;
            };
            (entry.msisdn.clone(), entry.payload.clone(), timer)
        };
        if let Some(h) = maybe_timer {
            self.wheel.cancel(h);
        }

        let meta = if !self.msg_meta.is_empty() {
            self.get_msg_meta(msg_id).cloned()
        } else {
            None
        };

        let channel = if let Some(ref m) = meta {
            if let Some(ref policy) = m.fallback_policy {
                fallback::resolve_fallback_channel(
                    m.agent_enabled_fallback,
                    policy,
                    m.is_plain_text,
                    m.text_len,
                )
            } else {
                FallbackChannel::Sms
            }
        } else {
            FallbackChannel::Sms
        };

        let msg_id_owned = msg_id.to_string();
        match channel {
            FallbackChannel::None => {
                self.fallback_dispatcher.record_skipped();
                if let Some(ref m) = meta {
                    if let Some(ref wh) = m.webhook {
                        self.emit_client_callback(
                            wh,
                            "event",
                            &msg_id_owned,
                            &msisdn,
                            "fallback_skipped",
                            m.ext_id.clone(),
                            None,
                            None,
                            None,
                        );
                    }
                }
                if !msg_id.starts_with("demo-") {
                    self.fsm.remove(msg_id);
                    self.msg_meta.remove(msg_id);
                    self.mark_wal_completed(msg_id);
                }
                return None;
            }
            FallbackChannel::Whatsapp => {
                let body = meta
                    .as_ref()
                    .and_then(|m| m.fallback_policy.as_ref())
                    .and_then(|p| p.fallback_body.clone())
                    .unwrap_or_else(|| rcs_payload_to_sms_text(&payload));
                self.fallback_dispatcher
                    .dispatch_whatsapp(&msg_id_owned, &msisdn, &body);
                if let Some(ref m) = meta {
                    if let Some(ref wh) = m.webhook {
                        self.emit_client_callback(
                            wh,
                            "event",
                            &msg_id_owned,
                            &msisdn,
                            "fallback_whatsapp",
                            m.ext_id.clone(),
                            Some(body),
                            None,
                            None,
                        );
                    }
                }
                if !msg_id.starts_with("demo-") {
                    self.fsm.remove(msg_id);
                    self.msg_meta.remove(msg_id);
                    self.mark_wal_completed(msg_id);
                }
                return None;
            }
            FallbackChannel::Email => {
                let body = meta
                    .as_ref()
                    .and_then(|m| m.fallback_policy.as_ref())
                    .and_then(|p| p.fallback_body.clone())
                    .unwrap_or_else(|| rcs_payload_to_sms_text(&payload));
                self.fallback_dispatcher
                    .dispatch_email(&msg_id_owned, &msisdn, &body);
                if let Some(ref m) = meta {
                    if let Some(ref wh) = m.webhook {
                        self.emit_client_callback(
                            wh,
                            "event",
                            &msg_id_owned,
                            &msisdn,
                            "fallback_email",
                            m.ext_id.clone(),
                            Some(body),
                            None,
                            None,
                        );
                    }
                }
                if !msg_id.starts_with("demo-") {
                    self.fsm.remove(msg_id);
                    self.msg_meta.remove(msg_id);
                    self.mark_wal_completed(msg_id);
                }
                return None;
            }
            FallbackChannel::Sms => {}
        }

        self.fallback_dispatcher.record_sms();
        self.metrics.fallback_sms.fetch_add(1, Ordering::Relaxed);
        let sms_text = meta
            .as_ref()
            .and_then(|m| m.fallback_policy.as_ref())
            .and_then(|p| p.fallback_body.clone())
            .unwrap_or_else(|| rcs_payload_to_sms_text(&payload));
        let need_tel = self.telemetry.is_enabled();
        let need_demo = self.demo_bus.has_subscribers();
        let msisdn_hash = if need_tel {
            xxh3_64(msisdn.as_bytes())
        } else {
            0
        };
        if need_tel {
            let (campaign_id, client_id, billing_type) = match meta {
                Some(ref m) => (
                    Arc::<str>::from(m.campaign_id.as_str()),
                    Arc::<str>::from(m.account_id.as_str()),
                    billing_type_label(m.billing_type),
                ),
                None => (
                    Arc::clone(&self.default_campaign),
                    Arc::clone(&self.default_client),
                    "single",
                ),
            };
            let latency_us = self
                .fsm
                .get(msg_id)
                .map(|e| e.created_at.elapsed().as_micros().clamp(1, u32::MAX as u128) as u32)
                .unwrap_or(1);
            self.telemetry.emit(TelemetryEvent {
                message_id: msg_id_owned.clone(),
                campaign_id,
                client_id,
                msisdn_hash,
                channel: "SMS",
                status: "FALLBACK_SMS",
                billing_type,
                button_label: String::new(),
                latency_us,
                timestamp_ms: TelemetryEvent::now_ms(),
            });
        }
        if need_demo {
            self.demo_bus
                .emit_if_demo(&msg_id_owned, &msisdn, "SMS", "FALLBACK_SMS", Some(&sms_text));
        }

        if let Some(ref m) = meta {
            if let Some(ref wh) = m.webhook {
                self.emit_client_callback(
                    wh,
                    "event",
                    &msg_id_owned,
                    &msisdn,
                    "fallback_sms",
                    m.ext_id.clone(),
                    Some(sms_text.clone()),
                    None,
                    None,
                );
            }
        }

        if let Some(smpp) = self.smpp.as_ref().map(Arc::clone) {
            let transliterate = meta.as_ref().map(|m| m.transliterate_sms).unwrap_or(true);
            let sender_id = meta
                .as_ref()
                .and_then(|m| m.sms_sender_id.clone())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "MotorRCS".to_string());
            let ref_num = self.sms_ref_counter;
            self.sms_ref_counter = self.sms_ref_counter.wrapping_add(1);
            let segments = encode_sms_segments(&sms_text, transliterate, ref_num);
            if segments.len() > 1 {
                self.metrics
                    .sms_multipart_segments
                    .fetch_add(segments.len() as u64, Ordering::Relaxed);
            }
            // Keep message in FSM (`FallbackSms`) & WAL pending until SMPP confirms ESME_ROK!
            return Some(SmppFallbackJob {
                smpp,
                msg_id: msg_id_owned,
                msisdn,
                sender_id,
                sms_text,
                segments,
                meta,
                msisdn_hash,
            });
        }

        // No SMPP server configured: still mark SentSms for FSM completeness
        if let Some(entry) = self.fsm.get_mut(msg_id) {
            let _ = entry.mark_sent_sms();
        }
        self.metrics.sent_sms.fetch_add(1, Ordering::Relaxed);
        self.demo_bus
            .emit_if_demo(&msg_id_owned, &msisdn, "SMS", "SENT_SMS", Some(&sms_text));
        if !msg_id.starts_with("demo-") {
            self.fsm.remove(msg_id);
            self.msg_meta.remove(msg_id);
            self.mark_wal_completed(msg_id);
        }
        None
    }
}

/// Dispatches an SMS fallback job over SMPP 3.4 using UDH-only multipart segments,
/// retrying transient SMPP/transport errors with exponential backoff, and only finalizing
/// FSM/WAL completion (`D\0`) after every segment receives `ESME_ROK`.
fn spawn_smpp_fallback(
    st_rc: &Rc<RefCell<WorkerLocalState>>,
    inflight: &Arc<AtomicU64>,
    job: SmppFallbackJob,
) {
    let st_task = Rc::clone(st_rc);
    let inf_task = Arc::clone(inflight);
    tokio::task::spawn_local(async move {
        let mut smsc_ids: Vec<String> = Vec::with_capacity(job.segments.len());
        let mut err_status: Option<(u16, &'static str)> = None;

        'segments: for seg in &job.segments {
            let body = seg.full_body();
            let mut attempt = 0u32;
            loop {
                // SMPP 3.4: UDH-only (sar = None) to avoid conflicting UDHI + SAR TLV rejection.
                match job
                    .smpp
                    .submit_sm_advanced(
                        &job.sender_id,
                        &job.msisdn,
                        seg.esm_class(),
                        seg.data_coding,
                        &body,
                        None,
                    )
                    .await
                {
                    Ok(resp) if resp.status == smpp_client::pdu::ESME_ROK => {
                        if !resp.message_id.is_empty() {
                            smsc_ids.push(resp.message_id);
                        }
                        break;
                    }
                    Ok(resp)
                        if smpp_client::pdu::is_retryable_status(resp.status)
                            && attempt < SMS_MAX_RETRIES =>
                    {
                        attempt += 1;
                        let backoff = Duration::from_millis(100u64 << (attempt - 1));
                        tracing::debug!(
                            msg_id = %job.msg_id,
                            status = resp.status,
                            attempt,
                            "retryable SMPP submit_sm_resp; backing off"
                        );
                        tokio::time::sleep(backoff).await;
                    }
                    Ok(resp) => {
                        let code = resp.status.min(u16::MAX as u32) as u16;
                        tracing::warn!(
                            msg_id = %job.msg_id,
                            status = resp.status,
                            "SMPP submit_sm rejected"
                        );
                        err_status = Some((code, "smpp_submit_rejected"));
                        break 'segments;
                    }
                    Err(err) if attempt < SMS_MAX_RETRIES => {
                        attempt += 1;
                        let backoff = Duration::from_millis(100u64 << (attempt - 1));
                        tracing::debug!(
                            msg_id = %job.msg_id,
                            error = %err,
                            attempt,
                            "SMPP submit_sm transport error; retrying"
                        );
                        tokio::time::sleep(backoff).await;
                    }
                    Err(err) => {
                        tracing::warn!(
                            msg_id = %job.msg_id,
                            error = %err,
                            "SMPP submit_sm failed after retries"
                        );
                        err_status = Some((503, "smpp_transport_failed"));
                        break 'segments;
                    }
                }
            }
        }

        let mut st = st_task.borrow_mut();
        if let Some((code, reason)) = err_status {
            st.metrics.sms_failed.fetch_add(1, Ordering::Relaxed);
            st.fail_message(&job.msg_id, &job.msisdn, Some(code), Some(reason));
            inf_task.store(st.fsm.len() as u64, Ordering::Relaxed);
            return;
        }

        if let Some(entry) = st.fsm.get_mut(&job.msg_id) {
            let _ = entry.mark_sent_sms();
        }
        st.metrics.sent_sms.fetch_add(1, Ordering::Relaxed);

        let now = Instant::now();
        let (campaign_arc, client_arc, billing_lbl) = match job.meta {
            Some(ref m) => (
                Arc::<str>::from(m.campaign_id.as_str()),
                Arc::<str>::from(m.account_id.as_str()),
                billing_type_label(m.billing_type),
            ),
            None => (
                Arc::clone(&st.default_campaign),
                Arc::clone(&st.default_client),
                "single",
            ),
        };
        for smsc_id in smsc_ids {
            st.insert_sms_dlr_context(
                smsc_id,
                SmsDlrContext {
                    msg_id: job.msg_id.clone(),
                    msisdn: job.msisdn.clone(),
                    campaign_id: Arc::clone(&campaign_arc),
                    client_id: Arc::clone(&client_arc),
                    billing_type: billing_lbl,
                    ext_id: job.meta.as_ref().and_then(|m| m.ext_id.clone()),
                    webhook: job.meta.as_ref().and_then(|m| m.webhook.clone()),
                    sent_at: now,
                },
            );
        }

        if st.telemetry.is_enabled() {
            let latency_us = st
                .fsm
                .get(&job.msg_id)
                .map(|e| e.created_at.elapsed().as_micros().clamp(1, u32::MAX as u128) as u32)
                .unwrap_or(1);
            st.telemetry.emit(TelemetryEvent {
                message_id: job.msg_id.clone(),
                campaign_id: campaign_arc,
                client_id: client_arc,
                msisdn_hash: job.msisdn_hash,
                channel: "SMS",
                status: "SENT_SMS",
                billing_type: billing_lbl,
                button_label: String::new(),
                latency_us,
                timestamp_ms: TelemetryEvent::now_ms(),
            });
        }
        if st.demo_bus.has_subscribers() {
            st.demo_bus.emit_if_demo(
                &job.msg_id,
                &job.msisdn,
                "SMS",
                "SENT_SMS",
                Some(&job.sms_text),
            );
        }

        if !job.msg_id.starts_with("demo-") {
            st.fsm.remove(&job.msg_id);
            st.msg_meta.remove(&job.msg_id);
            st.mark_wal_completed(&job.msg_id);
        }
        inf_task.store(st.fsm.len() as u64, Ordering::Relaxed);
    });
}

#[allow(clippy::too_many_arguments)]
async fn run_worker_loop(
    worker_id: usize,
    num_workers: usize,
    config: WorkerConfig,
    high_ring: Arc<LockFreeRingBuffer<WorkerCommand>>,
    low_ring: Arc<LockFreeRingBuffer<WorkerCommand>>,
    notify: Arc<Notify>,
    parked: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
    inflight: Arc<AtomicU64>,
    wal_handle: Arc<OnceLock<Arc<WalWriter>>>,
    metrics: Arc<EngineMetrics>,
) {
    let wal_path = config.wal_dir.join(format!("worker_{worker_id}.wal"));
    let replayed_records: Vec<PendingWalRecord> = if config.wal_replay && has_any_segments(&wal_path)
    {
        match WalReader::replay_state_from_base_with_options(
            &wal_path,
            Some(Duration::from_secs(600)),
            DEFAULT_MAX_REPLAY_IDEM_HASHES,
        ) {
            Ok(state) => {
                if state.salvaged_tail {
                    metrics.wal_errors.fetch_add(1, Ordering::Relaxed);
                }
                if let Some(ref idem_filter) = config.idempotency {
                    for h in state.seen_idem_hashes {
                        idem_filter.hydrate_hash(h);
                    }
                }
                if !state.pending.is_empty() {
                    tracing::info!(
                        worker = worker_id,
                        count = state.pending.len(),
                        path = %wal_path.display(),
                        "replaying pending WAL records"
                    );
                }
                state.pending
            }
            Err(err) => {
                metrics.wal_errors.fetch_add(1, Ordering::Relaxed);
                tracing::error!(
                    worker = worker_id,
                    path = %wal_path.display(),
                    error = %err,
                    "failed to replay WAL (sealed segment corruption); aborting replay for shard"
                );
                Vec::new()
            }
        }
    } else {
        Vec::new()
    };
    if let Some(ref rem) = config.wal_replay_remaining {
        rem.fetch_sub(1, Ordering::AcqRel);
    }

    let wal = match WalWriter::open(&wal_path, config.wal_config) {
        Ok(w) => Arc::new(w),
        Err(err) => {
            tracing::error!(worker = worker_id, error = %err, "failed to open worker WAL");
            return;
        }
    };
    let _ = wal_handle.set(Arc::clone(&wal));

    let rbm_endpoint = config
        .rbm_endpoint
        .clone()
        .unwrap_or_else(|| RbmEndpoint::from_socket_addr(config.rbm_addr));
    let rbm_pool = Rc::new(RbmClientPool::with_endpoint(
        rbm_endpoint,
        config.rbm_pool_size,
        config.oauth.clone(),
    ));
    rbm_pool.warmup().await;

    let telemetry = config
        .telemetry
        .clone()
        .unwrap_or_else(TelemetryCollector::noop);
    let demo_bus = config.demo_bus.clone().unwrap_or_default();
    let optouts = config
        .optouts
        .clone()
        .unwrap_or_else(|| Arc::new(OptOutRegistry::new()));
    let callback_dispatcher = config
        .callback_dispatcher
        .clone()
        .unwrap_or_else(ClientCallbackDispatcher::noop);
    let fallback_dispatcher = config
        .fallback_dispatcher
        .clone()
        .unwrap_or_else(|| MultichannelFallbackDispatcher::new(None, None));
    let billing = config
        .billing
        .clone()
        .unwrap_or_else(|| Arc::new(BillingTracker::new()));
    let capability_cache = config
        .capability_cache
        .clone()
        .unwrap_or_else(|| Arc::new(NegativeCapabilityCache::default()));
    let wal_replay = config.wal_replay;

    let (smpp, smpp_dlr_rx) = if let Some(smpp_addr) = config.smpp_addr {
        let (client, dlr_rx) =
            SmppClient::start_lazy(smpp_addr, &format!("motor-{worker_id}"), "secret", 256).await;
        let client = Arc::new(client);
        if let Some(ref mask) = config.smpp_connected_mask {
            let bit = 1u64 << (worker_id.min(63));
            if client.is_connected() {
                mask.fetch_or(bit, Ordering::Release);
            } else {
                mask.fetch_and(!bit, Ordering::Release);
            }
            let mask_mon = Arc::clone(mask);
            let cli_mon = Arc::clone(&client);
            let sd_mon = Arc::clone(&shutdown);
            tokio::task::spawn_local(async move {
                let mut iv = tokio::time::interval(Duration::from_millis(250));
                loop {
                    iv.tick().await;
                    if sd_mon.load(Ordering::Acquire) {
                        mask_mon.fetch_and(!bit, Ordering::Release);
                        break;
                    }
                    if cli_mon.is_connected() {
                        mask_mon.fetch_or(bit, Ordering::Release);
                    } else {
                        mask_mon.fetch_and(!bit, Ordering::Release);
                    }
                }
            });
        }
        (Some(client), Some(dlr_rx))
    } else {
        (None, None)
    };

    let per_worker_meta_cap = (MAX_TRACKED_META_TOTAL / num_workers.max(1)).max(4_096);
    let per_worker_conv_cap = (MAX_CONVERSATIONS_TOTAL / num_workers.max(1)).max(8_192);
    let per_worker_router_cap = (MAX_ROUTER_NUMBERS_TOTAL / num_workers.max(1)).max(2_048);

    let local_state = Rc::new(RefCell::new(WorkerLocalState {
        fsm: FxHashMap::with_capacity_and_hasher(8192, FxBuildHasher),
        msg_meta: FxHashMap::default(),
        msg_meta_order: VecDeque::new(),
        max_tracked_meta: per_worker_meta_cap,
        conversations: U64Map::with_capacity_and_hasher(8192, IdentityBuildHasher),
        conversations_order: VecDeque::new(),
        max_conversations: per_worker_conv_cap,
        conversation_router: ConversationRouter::with_limits(
            per_worker_router_cap,
            MAX_HISTORY_PER_MSISDN,
        ),
        msisdn_by_hash: U64Map::default(),
        msisdn_order: VecDeque::new(),
        sms_dlr_map: FxHashMap::default(),
        sms_dlr_order: VecDeque::new(),
        recent_delivered_primary: BloomFilter::with_false_pos(0.001)
            .expected_items(DELIVERED_BLOOM_ITEMS),
        recent_delivered_secondary: BloomFilter::with_false_pos(0.001)
            .expected_items(DELIVERED_BLOOM_ITEMS),
        recent_delivered_rotated: Instant::now(),
        delivered_since_check: 0,
        now_ms: now_epoch_ms(),
        wheel: TimingWheel::with_capacity(16_384),
        dlq: DeadLetterQueue::new(50, 2000, 3),
        metrics: Arc::clone(&metrics),
        smpp,
        telemetry,
        demo_bus,
        optouts,
        callback_dispatcher,
        fallback_dispatcher,
        billing,
        capability_cache: Arc::clone(&capability_cache),
        sms_ref_counter: 0,
        wal: Arc::clone(&wal),
        wal_replay,
        rcs_timeout: config.rcs_timeout,
        default_campaign: Arc::from("camp-default"),
        default_client: Arc::from("default"),
    }));

    // Correlate incoming SMPP Delivery Receipts (DLR) back to original msg_id/tenant.
    if let Some(mut dlr_rx) = smpp_dlr_rx {
        let st_dlr = Rc::clone(&local_state);
        tokio::task::spawn_local(async move {
            while let Some(dlr) = dlr_rx.recv().await {
                let parsed = smpp_client::pdu::parse_dlr_fields(&dlr.text);
                let delivered = parsed.is_delivered();
                let mut st = st_dlr.borrow_mut();
                let ctx = parsed
                    .id
                    .as_deref()
                    .and_then(|id| st.sms_dlr_map.remove(id));

                let (msg_id, msisdn, campaign_id, client_id, billing_type, latency_us) = match ctx {
                    Some(ref c) => (
                        c.msg_id.clone(),
                        c.msisdn.clone(),
                        Arc::clone(&c.campaign_id),
                        Arc::clone(&c.client_id),
                        c.billing_type,
                        c.sent_at.elapsed().as_micros().clamp(1, u32::MAX as u128) as u32,
                    ),
                    None => (
                        "unknown-dlr".to_string(),
                        dlr.source.clone(),
                        Arc::clone(&st.default_campaign),
                        Arc::clone(&st.default_client),
                        "single",
                        1000u32,
                    ),
                };

                if delivered {
                    st.metrics.delivered_sms.fetch_add(1, Ordering::Relaxed);
                    if st.telemetry.is_enabled() {
                        st.telemetry.emit(TelemetryEvent {
                            message_id: msg_id.clone(),
                            campaign_id,
                            client_id,
                            msisdn_hash: xxh3_64(msisdn.as_bytes()),
                            channel: "SMS",
                            status: "DELIVERED_SMS",
                            billing_type,
                            button_label: String::new(),
                            latency_us,
                            timestamp_ms: TelemetryEvent::now_ms(),
                        });
                    }
                    if st.demo_bus.has_subscribers() {
                        st.demo_bus.emit_if_demo(
                            &msg_id,
                            &dlr.source,
                            "SMS",
                            "DELIVERED_SMS",
                            Some(&dlr.text),
                        );
                    }
                    if let Some(ref c) = ctx {
                        if let Some(ref wh) = c.webhook {
                            st.emit_client_callback(
                                wh,
                                "event",
                                &c.msg_id,
                                &c.msisdn,
                                "delivered_sms",
                                c.ext_id.clone(),
                                None,
                                None,
                                None,
                            );
                        }
                    }
                } else {
                    st.metrics.sms_failed.fetch_add(1, Ordering::Relaxed);
                    if st.telemetry.is_enabled() {
                        st.telemetry.emit(TelemetryEvent {
                            message_id: msg_id.clone(),
                            campaign_id,
                            client_id,
                            msisdn_hash: xxh3_64(msisdn.as_bytes()),
                            channel: "SMS",
                            status: "FAILED_SMS",
                            billing_type,
                            button_label: String::new(),
                            latency_us,
                            timestamp_ms: TelemetryEvent::now_ms(),
                        });
                    }
                    if let Some(ref c) = ctx {
                        if let Some(ref wh) = c.webhook {
                            let err_code = parsed
                                .err
                                .as_deref()
                                .and_then(|e| e.parse::<u16>().ok());
                            let err_msg = parsed
                                .stat
                                .clone()
                                .unwrap_or_else(|| "SMS_UNDELIV".to_string());
                            st.emit_client_callback(
                                wh,
                                "event",
                                &c.msg_id,
                                &c.msisdn,
                                "sms_failed",
                                c.ext_id.clone(),
                                None,
                                err_code,
                                Some(err_msg),
                            );
                        }
                    }
                }
            }
        });
    }

    // Enqueue recovered pending WAL records into FSM + RBM dispatch pool
    // AFTER the HTTP edge listener is bound (when `server_ready` is supplied)
    // so early delivery webhooks never miss the listening port.
    let ttl_secs = Some((config.rcs_timeout.as_secs()).max(1));
    if !replayed_records.is_empty() {
        let ready_opt = config.server_ready.clone();
        let pool_replay = Rc::clone(&rbm_pool);
        let m_replay = Arc::clone(&metrics);
        let inf_replay = Arc::clone(&inflight);
        let st_replay = Rc::clone(&local_state);
        tokio::task::spawn_local(async move {
            if let Some(mut ready) = ready_opt {
                if ready.wait_for(|&r| r).await.is_err() {
                    return;
                }
            }
            let replay_sem = Arc::new(Semaphore::new(256));
            for rec in replayed_records {
                let Ok(permit) = Arc::clone(&replay_sem).acquire_owned().await else {
                    break;
                };
                m_replay.wal_replayed.fetch_add(1, Ordering::Relaxed);
                let msg_id = rec.msg_id;
                let msisdn = rec.msisdn;
                let payload = rec.payload;
                {
                    let mut st = st_replay.borrow_mut();
                    let seg_idx = st.wal.active_segment_index();
                    st.emit_event(&msg_id, &msisdn, "RCS", "QUEUED");
                    let mut entry = MessageEntry::new(msisdn.clone(), payload.clone());
                    entry.wal_seg_idx = seg_idx;
                    st.fsm.insert(msg_id.clone(), entry);
                    inf_replay.store(st.fsm.len() as u64, Ordering::Relaxed);
                }
                let pool = Rc::clone(&pool_replay);
                let m_rbm = Arc::clone(&m_replay);
                let inf_rbm = Arc::clone(&inf_replay);
                let st_inner = Rc::clone(&st_replay);
                tokio::task::spawn_local(async move {
                    let _permit = permit;
                    match pool.dispatch(&msg_id, &msisdn, payload.clone(), ttl_secs).await {
                        Ok(RbmOutcome::Accepted) => {
                            m_rbm.dispatched_rbm.fetch_add(1, Ordering::Relaxed);
                            let mut st = st_inner.borrow_mut();
                            let timeout = st.rcs_timeout;
                            let is_queued = st
                                .fsm
                                .get(&msg_id)
                                .is_some_and(|e| e.state == MessageState::Queued);
                            if is_queued {
                                let handle = st.wheel.schedule(timeout, msg_id.clone());
                                if let Some(e) = st.fsm.get_mut(&msg_id) {
                                    e.mark_sent_rcs(handle);
                                }
                                st.emit_event(&msg_id, &msisdn, "RCS", "SENT_RCS");
                            }
                        }
                        Ok(RbmOutcome::NoRcs) => {
                            let job = {
                                let mut st = st_inner.borrow_mut();
                                let now = st.now_ms;
                                st.capability_cache.mark_no_rcs(&msisdn, now);
                                let job = st.trigger_fallback(&msg_id);
                                inf_rbm.store(st.fsm.len() as u64, Ordering::Relaxed);
                                job
                            };
                            if let Some(j) = job {
                                spawn_smpp_fallback(&st_inner, &inf_rbm, j);
                            }
                        }
                        Ok(RbmOutcome::PermanentError(status)) => {
                            m_rbm.rbm_errors.fetch_add(1, Ordering::Relaxed);
                            let mut st = st_inner.borrow_mut();
                            st.fail_message(
                                &msg_id,
                                &msisdn,
                                Some(status),
                                Some("rbm_permanent_error"),
                            );
                            inf_rbm.store(st.fsm.len() as u64, Ordering::Relaxed);
                        }
                        Ok(RbmOutcome::RetryableError {
                            status,
                            retry_after_secs,
                        }) => {
                            m_rbm.rbm_errors.fetch_add(1, Ordering::Relaxed);
                            let mut st = st_inner.borrow_mut();
                            st.metrics.dlq_enqueued.fetch_add(1, Ordering::Relaxed);
                            let min_delay = retry_after_secs.map(Duration::from_secs);
                            if !st.push_dlq(
                                msg_id.clone(),
                                msisdn.clone(),
                                payload,
                                0,
                                min_delay,
                                true,
                            ) {
                                st.fail_message(
                                    &msg_id,
                                    &msisdn,
                                    Some(status),
                                    Some("rbm_dispatch_failed"),
                                );
                                inf_rbm.store(st.fsm.len() as u64, Ordering::Relaxed);
                            }
                        }
                        Err(_) => {
                            m_rbm.rbm_errors.fetch_add(1, Ordering::Relaxed);
                            let mut st = st_inner.borrow_mut();
                            st.metrics.dlq_enqueued.fetch_add(1, Ordering::Relaxed);
                            if !st.push_dlq(
                                msg_id.clone(),
                                msisdn.clone(),
                                payload,
                                0,
                                None,
                                true,
                            ) {
                                st.fail_message(
                                    &msg_id,
                                    &msisdn,
                                    Some(502),
                                    Some("rbm_dispatch_failed"),
                                );
                                inf_rbm.store(st.fsm.len() as u64, Ordering::Relaxed);
                            }
                        }
                    }
                });
            }
        });
    }

    struct PendingSend {
        msg_id: String,
        msisdn: String,
        payload: Bytes,
        meta: Option<Box<SendMessageMeta>>,
        idem_hash: Option<u128>,
        tenant_permit: Option<TenantInflightPermit>,
        wal_ack: Option<oneshot::Sender<Result<(), ()>>>,
        batch_ack: Option<Rc<BatchAck>>,
    }

    // Lock-free single-threaded batch completion tracker (zero atomics, zero mutex).
    struct BatchAck {
        remaining: Cell<usize>,
        failed: Cell<bool>,
        tx: Cell<Option<oneshot::Sender<Result<(), ()>>>>,
    }

    impl BatchAck {
        fn new(count: usize, tx: oneshot::Sender<Result<(), ()>>) -> Rc<Self> {
            Rc::new(Self {
                remaining: Cell::new(count),
                failed: Cell::new(false),
                tx: Cell::new(Some(tx)),
            })
        }

        #[inline]
        fn complete(&self, ok: bool) {
            if !ok {
                self.failed.set(true);
            }
            let rem = self.remaining.get().saturating_sub(1);
            self.remaining.set(rem);
            if rem == 0 {
                if let Some(tx) = self.tx.take() {
                    let res = if self.failed.get() { Err(()) } else { Ok(()) };
                    let _ = tx.send(res);
                }
            }
        }
    }

    let batch_pool: Rc<RefCell<Vec<Vec<PendingSend>>>> = Rc::new(RefCell::new(vec![
        Vec::with_capacity(MAX_DRAIN_PER_ITER),
        Vec::with_capacity(MAX_DRAIN_PER_ITER),
    ]));
    let mut send_batch: Vec<PendingSend> = Vec::with_capacity(MAX_DRAIN_PER_ITER);
    let mut expired_ids: Vec<String> = Vec::with_capacity(256);
    let mut dlq_ready: Vec<DlqItem> = Vec::with_capacity(64);
    let mut tick_interval = tokio::time::interval(Duration::from_millis(100));
    tick_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last_tick = Instant::now();
    let mut ticks: u64 = 0;

    let run_maintenance = |elapsed: Duration,
                               expired_ids: &mut Vec<String>,
                               dlq_ready: &mut Vec<DlqItem>,
                               ticks: &mut u64| {
        let to_revoke: Vec<(String, String, Option<String>)> = {
            let mut st = local_state.borrow_mut();
            st.wheel.advance(elapsed, expired_ids);
            st.pop_dlq_ready(dlq_ready);
            expired_ids
                .drain(..)
                .filter_map(|id| {
                    let msisdn = st.fsm.get(&id).map(|e| e.msisdn.clone())?;
                    let agent_gw_id = st.get_msg_meta(&id).map(|m| m.agent_gw_id.clone());
                    Some((id, msisdn, agent_gw_id))
                })
                .collect()
        };

        // Revoke timed-out RBM messages (DELETE .../agentMessages/{id}) before SMS fallback
        // so the handset does not receive both RCS and SMS.
        for (id, msisdn, agent_gw_id) in to_revoke {
            let pool = Rc::clone(&rbm_pool);
            let st_rev = Rc::clone(&local_state);
            let inf_rev = Arc::clone(&inflight);
            let m_rev = Arc::clone(&metrics);
            tokio::task::spawn_local(async move {
                if pool
                    .revoke_for_agent(&msisdn, &id, agent_gw_id.as_deref())
                    .await
                    .unwrap_or(false)
                {
                    m_rev.rbm_revokes_sent.fetch_add(1, Ordering::Relaxed);
                }
                let job = {
                    let mut st = st_rev.borrow_mut();
                    let job = st.trigger_fallback(&id);
                    inf_rev.store(st.fsm.len() as u64, Ordering::Relaxed);
                    job
                };
                if let Some(j) = job {
                    spawn_smpp_fallback(&st_rev, &inf_rev, j);
                }
            });
        }

        // Retry DLQ items on RBM before falling back to SMS when retries are exhausted.
        for item in dlq_ready.drain(..) {
            let pool = Rc::clone(&rbm_pool);
            let st_dlq = Rc::clone(&local_state);
            let m_dlq = Arc::clone(&metrics);
            let inf_dlq = Arc::clone(&inflight);
            tokio::task::spawn_local(async move {
                let (still_pending, agent_gw_id) = {
                    let st = st_dlq.borrow();
                    let pending = st.fsm.get(&item.msg_id).is_some_and(|e| {
                        e.state == MessageState::Queued || e.state == MessageState::SentRcs
                    });
                    let gw = st.get_msg_meta(&item.msg_id).map(|m| m.agent_gw_id.clone());
                    (pending, gw)
                };
                if !still_pending {
                    return;
                }
                match pool
                    .dispatch_for_agent(
                        &item.msg_id,
                        &item.msisdn,
                        agent_gw_id.as_deref(),
                        item.payload.clone(),
                        ttl_secs,
                    )
                    .await
                {
                    Ok(RbmOutcome::Accepted) => {
                        m_dlq.dispatched_rbm.fetch_add(1, Ordering::Relaxed);
                        let mut st = st_dlq.borrow_mut();
                        let timeout = st.rcs_timeout;
                        let is_queued = st
                            .fsm
                            .get(&item.msg_id)
                            .is_some_and(|e| e.state == MessageState::Queued);
                        if is_queued {
                            let handle = st.wheel.schedule(timeout, item.msg_id.clone());
                            if let Some(e) = st.fsm.get_mut(&item.msg_id) {
                                e.mark_sent_rcs(handle);
                            }
                        }
                    }
                    Ok(RbmOutcome::NoRcs) => {
                        let job = {
                            let mut st = st_dlq.borrow_mut();
                            let now = st.now_ms;
                            st.capability_cache.mark_no_rcs(&item.msisdn, now);
                            let job = st.trigger_fallback(&item.msg_id);
                            inf_dlq.store(st.fsm.len() as u64, Ordering::Relaxed);
                            job
                        };
                        if let Some(j) = job {
                            spawn_smpp_fallback(&st_dlq, &inf_dlq, j);
                        }
                    }
                    Ok(RbmOutcome::PermanentError(status)) => {
                        m_dlq.rbm_errors.fetch_add(1, Ordering::Relaxed);
                        let mut st = st_dlq.borrow_mut();
                        st.fail_message(
                            &item.msg_id,
                            &item.msisdn,
                            Some(status),
                            Some("rbm_permanent_error"),
                        );
                        inf_dlq.store(st.fsm.len() as u64, Ordering::Relaxed);
                    }
                    Ok(RbmOutcome::RetryableError {
                        retry_after_secs, ..
                    }) => {
                        let job = {
                            let mut st = st_dlq.borrow_mut();
                            let min_delay = retry_after_secs.map(Duration::from_secs);
                            if !st.push_dlq(
                                item.msg_id.clone(),
                                item.msisdn.clone(),
                                item.payload,
                                item.attempt,
                                min_delay,
                                false,
                            ) {
                                let job = st.trigger_fallback(&item.msg_id);
                                inf_dlq.store(st.fsm.len() as u64, Ordering::Relaxed);
                                job
                            } else {
                                None
                            }
                        };
                        if let Some(j) = job {
                            spawn_smpp_fallback(&st_dlq, &inf_dlq, j);
                        }
                    }
                    Err(_) => {
                        let job = {
                            let mut st = st_dlq.borrow_mut();
                            if !st.push_dlq(
                                item.msg_id.clone(),
                                item.msisdn.clone(),
                                item.payload,
                                item.attempt,
                                None,
                                false,
                            ) {
                                let job = st.trigger_fallback(&item.msg_id);
                                inf_dlq.store(st.fsm.len() as u64, Ordering::Relaxed);
                                job
                            } else {
                                None
                            }
                        };
                        if let Some(j) = job {
                            spawn_smpp_fallback(&st_dlq, &inf_dlq, j);
                        }
                    }
                }
            });
        }

        let mut st = local_state.borrow_mut();
        inflight.store(st.fsm.len() as u64, Ordering::Relaxed);
        st.now_ms = now_epoch_ms();
        *ticks = ticks.wrapping_add(1);
        if *ticks % 100 == 0 {
            st.prune_expired_conversations();
            st.prune_expired_msg_meta();
            st.prune_expired_sms_dlrs();
        }
        if st.wal_replay && *ticks % 600 == 0 {
            let min_pending_seg = st.fsm.values().map(|e| e.wal_seg_idx).min();
            let _ = st
                .wal
                .prune_sealed_segments(Duration::from_secs(600), min_pending_seg);
        }
    };

    loop {
        // Always service 100ms wheel/DLQ/TTL ticks even under 100% continuous send saturation.
        let tick_elapsed = last_tick.elapsed();
        if tick_elapsed >= Duration::from_millis(100) {
            last_tick = Instant::now();
            run_maintenance(tick_elapsed, &mut expired_ids, &mut dlq_ready, &mut ticks);
        }

        let mut fsm_dirty = false;
        let mut drained_cmds = 0usize;
        while drained_cmds < MAX_DRAIN_PER_ITER && send_batch.len() < MAX_DRAIN_PER_ITER {
            let next_cmd = if let Some(cmd) = high_ring.try_pop() {
                metrics.high_prio_processed.fetch_add(1, Ordering::Relaxed);
                Some(cmd)
            } else {
                low_ring.try_pop()
            };
            if next_cmd.is_some() {
                drained_cmds += 1;
            }
            match next_cmd {
                Some(WorkerCommand::SendMessage(cmd)) => {
                    let SendMessageCmd {
                        msg_id,
                        msisdn,
                        payload,
                        meta,
                        idem_hash,
                        tenant_permit,
                        wal_ack,
                    } = *cmd;
                    send_batch.push(PendingSend {
                        msg_id,
                        msisdn,
                        payload,
                        meta,
                        idem_hash,
                        tenant_permit,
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
                            meta: item.meta,
                            idem_hash: item.idem_hash,
                            tenant_permit: item.tenant_permit,
                            wal_ack: None,
                            batch_ack: Some(Rc::clone(&ack)),
                        });
                    }
                }
                Some(WorkerCommand::UserMessage {
                    msisdn_hash,
                    enqueued_us,
                    payload,
                }) => {
                    let (text, agent_id) = match payload {
                        Some(p) => (p.text, p.agent_id),
                        None => (None, None),
                    };
                    metrics.callback_queue.record(elapsed_since_us(enqueued_us));
                    let mut st = local_state.borrow_mut();
                    let new_session = st.handle_user_message(msisdn_hash);
                    let owner_ctx = if !st.conversation_router.is_empty() {
                        st.conversation_router
                            .resolve_inbound_owner(msisdn_hash, agent_id.as_deref())
                            .cloned()
                    } else {
                        None
                    };
                    let owner_acct = owner_ctx
                        .as_ref()
                        .map(|c| c.account_id.as_str())
                        .unwrap_or("default");
                    st.billing.record_classified_for(owner_acct, BillingType::Basic);
                    if new_session {
                        st.billing
                            .record_classified_for(owner_acct, BillingType::Session);
                    }
                    if let Some(msisdn_known) = st.msisdn_by_hash.get(&msisdn_hash).cloned() {
                        st.capability_cache.invalidate(&msisdn_known);
                    }
                    if let Some(ref t) = text {
                        if phone::is_optout_keyword(t) {
                            if let Some(msisdn) = st.msisdn_by_hash.get(&msisdn_hash).cloned() {
                                if !st.optouts.is_opted_out(&msisdn) {
                                    st.optouts.opt_out(&msisdn, "keyword");
                                    st.metrics.optout_auto.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        }
                    }
                    if let Some(ctx) = owner_ctx {
                        if let Some(wh) = ctx.webhook {
                            let msisdn = st
                                .msisdn_by_hash
                                .get(&msisdn_hash)
                                .cloned()
                                .unwrap_or_default();
                            st.emit_client_callback(
                                &wh,
                                "message",
                                &ctx.msg_id,
                                &msisdn,
                                "received",
                                ctx.ext_id,
                                text,
                                None,
                                None,
                            );
                        }
                    }
                }
                Some(WorkerCommand::Click(click)) => {
                    let ClickCommand {
                        msg_id,
                        msisdn_hash,
                        button_type,
                        label,
                        enqueued_us,
                    } = *click;
                    metrics.callback_queue.record(elapsed_since_us(enqueued_us));
                    let mut st = local_state.borrow_mut();
                    st.metrics.clicks.fetch_add(1, Ordering::Relaxed);
                    let click_acct = st
                        .get_msg_meta(&msg_id)
                        .map(|m| m.account_id.clone());
                    if let Some(ref acct) = click_acct {
                        st.billing.record_click_for(acct);
                    } else {
                        st.billing.record_click_for("default");
                    }

                    let mut msisdn_opt: Option<String> = None;
                    let mut cancel_timer = None;
                    if let Some(entry) = st.fsm.get_mut(&msg_id) {
                        msisdn_opt = Some(entry.msisdn.clone());
                        cancel_timer = entry.timer.take();
                        if matches!(entry.state, MessageState::Queued | MessageState::SentRcs) {
                            let _ = entry.on_rcs_delivered();
                        }
                    }
                    if let Some(h) = cancel_timer {
                        st.wheel.cancel(h);
                    }
                    if msisdn_opt.is_none() && !st.msisdn_by_hash.is_empty() {
                        msisdn_opt = st.msisdn_by_hash.get(&msisdn_hash).cloned();
                    }
                    let msisdn = msisdn_opt.unwrap_or_default();
                    st.emit_event_with_label(&msg_id, &msisdn, "RCS", "CLICK", &label);

                    let mut dispatched_cb = false;
                    if !st.msg_meta.is_empty() {
                        if let Some(meta) = st.get_msg_meta(&msg_id).cloned() {
                            if let Some(ref wh) = meta.webhook {
                                st.emit_client_callback(
                                    wh,
                                    "event",
                                    &msg_id,
                                    &msisdn,
                                    "click",
                                    meta.ext_id.clone(),
                                    Some(label.clone()),
                                    None,
                                    None,
                                );
                            }
                            dispatched_cb = true;
                        }
                    }
                    if !dispatched_cb && !st.conversation_router.is_empty() {
                        if let Some(ctx) =
                            st.conversation_router.resolve_inbound_owner(msisdn_hash, None)
                        {
                            if let Some(wh) = ctx.webhook.clone() {
                                let ext_id = ctx.ext_id.clone();
                                st.emit_client_callback(
                                    &wh,
                                    "event",
                                    &msg_id,
                                    &msisdn,
                                    "click",
                                    ext_id,
                                    Some(label),
                                    None,
                                    None,
                                );
                            }
                        }
                    }
                    let _ = button_type;
                }
                Some(WorkerCommand::TtlExpired {
                    msg_id,
                    enqueued_us,
                }) => {
                    metrics.callback_queue.record(elapsed_since_us(enqueued_us));
                    let job = {
                        let mut st = local_state.borrow_mut();
                        let job = st.trigger_fallback(&msg_id);
                        inflight.store(st.fsm.len() as u64, Ordering::Relaxed);
                        job
                    };
                    if let Some(j) = job {
                        spawn_smpp_fallback(&local_state, &inflight, j);
                    }
                }
                Some(WorkerCommand::RbmWebhook {
                    msg_id,
                    event,
                    enqueued_us,
                }) => {
                    metrics.callback_queue.record(elapsed_since_us(enqueued_us));
                    let mut st = local_state.borrow_mut();
                    let (outcome, is_delivered) = if let Some(entry) = st.fsm.get_mut(&msg_id) {
                        match event {
                            RbmWebhookEvent::Delivered => (entry.on_rcs_delivered(), true),
                            RbmWebhookEvent::Read => (entry.on_rcs_read(), false),
                            RbmWebhookEvent::UserMessage => {
                                let h = xxh3_64(entry.msisdn.as_bytes());
                                let new_session = st.handle_user_message(h);
                                st.billing.record_basic();
                                if new_session {
                                    st.billing.record_session();
                                }
                                continue;
                            }
                        }
                    } else if event == RbmWebhookEvent::Read
                        && st.was_recently_delivered_rcs(&msg_id)
                    {
                        st.metrics.read_rcs.fetch_add(1, Ordering::Relaxed);
                        if !st.msg_meta.is_empty() {
                            if let Some(meta) = st.remove_msg_meta(&msg_id) {
                                if let Some(ref wh) = meta.webhook {
                                    st.emit_client_callback(
                                        wh,
                                        "event",
                                        &msg_id,
                                        "",
                                        "read",
                                        meta.ext_id.clone(),
                                        None,
                                        None,
                                        None,
                                    );
                                }
                            }
                        }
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
                            let has_meta = !st.msg_meta.is_empty();
                            let msisdn_copy = if need_emit || has_meta {
                                st.fsm
                                    .get(&msg_id)
                                    .map(|e| e.msisdn.clone())
                                    .unwrap_or_default()
                            } else {
                                String::new()
                            };
                            if is_delivered {
                                st.metrics.delivered_rcs.fetch_add(1, Ordering::Relaxed);
                                let (billing_type, acct_opt) = if has_meta {
                                    if let Some(meta) = st.get_msg_meta(&msg_id).cloned() {
                                        if let Some(ref wh) = meta.webhook {
                                            st.emit_client_callback(
                                                wh,
                                                "event",
                                                &msg_id,
                                                &msisdn_copy,
                                                "delivered",
                                                meta.ext_id.clone(),
                                                None,
                                                None,
                                                None,
                                            );
                                            st.mark_msg_meta_delivered(&msg_id);
                                        } else if !msg_id.starts_with("demo-") {
                                            st.remove_msg_meta(&msg_id);
                                        }
                                        (meta.billing_type, Some(meta.account_id))
                                    } else {
                                        (BillingType::Single, None)
                                    }
                                } else {
                                    (BillingType::Single, None)
                                };
                                match acct_opt {
                                    Some(ref acct) => st.billing.record_classified_for(acct, billing_type),
                                    None => st.billing.record_classified_for("default", billing_type),
                                }
                                if !msisdn_copy.is_empty() {
                                    st.capability_cache.invalidate(&msisdn_copy);
                                }
                                if need_emit {
                                    st.emit_event(&msg_id, &msisdn_copy, "RCS", "DELIVERED_RCS");
                                }
                                if !msg_id.starts_with("demo-") {
                                    st.record_delivered_rcs(&msg_id);
                                    if st.fsm.remove(&msg_id).is_some() {
                                        st.mark_wal_completed(&msg_id);
                                    }
                                }
                            } else {
                                st.metrics.read_rcs.fetch_add(1, Ordering::Relaxed);
                                if has_meta {
                                    if let Some(meta) = st.remove_msg_meta(&msg_id) {
                                        if let Some(ref wh) = meta.webhook {
                                            st.emit_client_callback(
                                                wh,
                                                "event",
                                                &msg_id,
                                                &msisdn_copy,
                                                "read",
                                                meta.ext_id.clone(),
                                                None,
                                                None,
                                                None,
                                            );
                                        }
                                    }
                                }
                                if need_emit {
                                    st.emit_event(&msg_id, &msisdn_copy, "RCS", "READ_RCS");
                                }
                                if st.fsm.remove(&msg_id).is_some() {
                                    st.mark_wal_completed(&msg_id);
                                }
                            }
                        }
                        WebhookOutcome::Discarded => {
                            st.metrics.late_rcs_discarded.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    fsm_dirty = true;
                }
                None => break,
            }
        }
        if fsm_dirty {
            inflight.store(local_state.borrow().fsm.len() as u64, Ordering::Relaxed);
        }

        if send_batch.is_empty() {
            if shutdown.load(Ordering::Acquire) {
                break;
            }
            if drained_cmds >= MAX_DRAIN_PER_ITER {
                tokio::task::yield_now().await;
                continue;
            }
            // Dekker fence: publish `parked = true` before final empty check so no producer wakeup is lost.
            parked.store(true, Ordering::SeqCst);
            if !high_ring.is_empty() || !low_ring.is_empty() {
                parked.store(false, Ordering::Release);
                continue;
            }
            tokio::select! {
                _ = notify.notified() => {}
                _ = tick_interval.tick() => {
                    parked.store(false, Ordering::Release);
                    let elapsed = last_tick.elapsed();
                    last_tick = Instant::now();
                    run_maintenance(elapsed, &mut expired_ids, &mut dlq_ready, &mut ticks);
                }
            }
            parked.store(false, Ordering::Release);
            continue;
        }

        // Pack the entire drained batch into a single non-blocking WAL transfer.
        let mut wal_records = Vec::with_capacity(send_batch.len());
        for item in &send_batch {
            let wal_bytes = if wal_replay {
                encode_pending_with_idem(&item.msg_id, &item.msisdn, item.idem_hash, &item.payload)
            } else {
                item.payload.clone()
            };
            wal_records.push(wal_bytes);
        }

        let mut max_seq = 0u64;
        let mut wal_ok = false;
        let mut pending_records = Some(wal_records);
        for attempt in 0..8 {
            let recs = pending_records.take().unwrap();
            match wal.try_enqueue_batch(recs) {
                Ok(seq) => {
                    max_seq = seq;
                    wal_ok = true;
                    break;
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock && attempt < 7 => {
                    // Yield so LocalSet tasks + WAL writer drain without blocking the OS thread.
                    tokio::task::yield_now().await;
                    let mut rebuild = Vec::with_capacity(send_batch.len());
                    for item in &send_batch {
                        rebuild.push(if wal_replay {
                            encode_pending_with_idem(
                                &item.msg_id,
                                &item.msisdn,
                                item.idem_hash,
                                &item.payload,
                            )
                        } else {
                            item.payload.clone()
                        });
                    }
                    pending_records = Some(rebuild);
                }
                Err(err) => {
                    tracing::error!(worker = worker_id, error = %err, "WAL batch enqueue failed");
                    break;
                }
            }
        }

        if wal_ok && max_seq > 0 {
            let wal = Arc::clone(&wal);
            let rbm_pool = Rc::clone(&rbm_pool);
            let m = Arc::clone(&metrics);
            let inf = Arc::clone(&inflight);
            let st_rc = Rc::clone(&local_state);
            let pool_ref = Rc::clone(&batch_pool);
            let next_buf = batch_pool
                .borrow_mut()
                .pop()
                .unwrap_or_else(|| Vec::with_capacity(MAX_DRAIN_PER_ITER));
            let mut committed_batch = std::mem::replace(&mut send_batch, next_buf);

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
                    meta,
                    idem_hash: _,
                    tenant_permit,
                    wal_ack,
                    batch_ack,
                } in committed_batch.drain(..)
                {
                    if commit_ok {
                        m.accepted.fetch_add(1, Ordering::Relaxed);
                        if let Some(tx) = wal_ack {
                            let _ = tx.send(Ok(()));
                        }
                        if let Some(ba) = batch_ack {
                            ba.complete(true);
                        }

                        let agent_gw_id = meta.as_ref().map(|m| m.agent_gw_id.clone());
                        let (known_no_rcs, neg_cap_job) = {
                            let mut st = st_rc.borrow_mut();
                            let seg_idx = st.wal.active_segment_index();
                            st.emit_event(&msg_id, &msisdn, "RCS", "QUEUED");
                            let mut entry = MessageEntry::new(msisdn.clone(), payload.clone());
                            entry.wal_seg_idx = seg_idx;
                            entry.tenant_permit = tenant_permit;
                            st.fsm.insert(msg_id.clone(), entry);
                            if let Some(meta_box) = meta {
                                let h = xxh3_64(msisdn.as_bytes());
                                let sent_at_ms = st.now_ms;
                                st.conversation_router.record_outbound(
                                    h,
                                    OutboundContext {
                                        msg_id: msg_id.clone(),
                                        account_id: meta_box.account_id.clone(),
                                        agent_id: meta_box.agent_gw_id.clone(),
                                        campaign_id: meta_box.campaign_id.clone(),
                                        ext_id: meta_box.ext_id.clone(),
                                        webhook: meta_box.webhook.clone(),
                                        sent_at_ms,
                                    },
                                );
                                st.insert_msisdn_reverse(h, msisdn.clone());
                                st.insert_msg_meta(msg_id.clone(), meta_box);
                            }
                            let now = st.now_ms;
                            let hit = st.capability_cache.is_known_no_rcs(&msisdn, now);
                            let job = if hit {
                                st.metrics.neg_cap_cache_hits.fetch_add(1, Ordering::Relaxed);
                                st.trigger_fallback(&msg_id)
                            } else {
                                None
                            };
                            inf.store(st.fsm.len() as u64, Ordering::Relaxed);
                            (hit, job)
                        };
                        if let Some(j) = neg_cap_job {
                            spawn_smpp_fallback(&st_rc, &inf, j);
                        }
                        if known_no_rcs {
                            continue;
                        }

                        let pool = Rc::clone(&rbm_pool);
                        let m_rbm = Arc::clone(&m);
                        let inf_rbm = Arc::clone(&inf);
                        let st_inner = Rc::clone(&st_rc);
                        tokio::task::spawn_local(async move {
                            match pool
                                .dispatch_for_agent(
                                    &msg_id,
                                    &msisdn,
                                    agent_gw_id.as_deref(),
                                    payload.clone(),
                                    ttl_secs,
                                )
                                .await
                            {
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
                                    let job = {
                                        let mut st = st_inner.borrow_mut();
                                        let now = st.now_ms;
                                        st.capability_cache.mark_no_rcs(&msisdn, now);
                                        let job = st.trigger_fallback(&msg_id);
                                        inf_rbm.store(st.fsm.len() as u64, Ordering::Relaxed);
                                        job
                                    };
                                    if let Some(j) = job {
                                        spawn_smpp_fallback(&st_inner, &inf_rbm, j);
                                    }
                                }
                                Ok(RbmOutcome::PermanentError(status)) => {
                                    m_rbm.rbm_errors.fetch_add(1, Ordering::Relaxed);
                                    let mut st = st_inner.borrow_mut();
                                    st.fail_message(
                                        &msg_id,
                                        &msisdn,
                                        Some(status),
                                        Some("rbm_permanent_error"),
                                    );
                                    inf_rbm.store(st.fsm.len() as u64, Ordering::Relaxed);
                                }
                                Ok(RbmOutcome::RetryableError {
                                    status,
                                    retry_after_secs,
                                }) => {
                                    m_rbm.rbm_errors.fetch_add(1, Ordering::Relaxed);
                                    let mut st = st_inner.borrow_mut();
                                    st.metrics.dlq_enqueued.fetch_add(1, Ordering::Relaxed);
                                    let min_delay = retry_after_secs.map(Duration::from_secs);
                                    if !st.push_dlq(
                                        msg_id.clone(),
                                        msisdn.clone(),
                                        payload,
                                        0,
                                        min_delay,
                                        true,
                                    ) {
                                        st.fail_message(
                                            &msg_id,
                                            &msisdn,
                                            Some(status),
                                            Some("rbm_dispatch_failed"),
                                        );
                                        inf_rbm.store(st.fsm.len() as u64, Ordering::Relaxed);
                                    }
                                }
                                Err(_) => {
                                    m_rbm.rbm_errors.fetch_add(1, Ordering::Relaxed);
                                    let mut st = st_inner.borrow_mut();
                                    st.metrics.dlq_enqueued.fetch_add(1, Ordering::Relaxed);
                                    if !st.push_dlq(
                                        msg_id.clone(),
                                        msisdn.clone(),
                                        payload,
                                        0,
                                        None,
                                        true,
                                    ) {
                                        st.fail_message(
                                            &msg_id,
                                            &msisdn,
                                            Some(502),
                                            Some("rbm_dispatch_failed"),
                                        );
                                        inf_rbm.store(st.fsm.len() as u64, Ordering::Relaxed);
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

                // Recycle the drained batch buffer to avoid repeated glibc mmap/munmap churn.
                let mut pool_guard = pool_ref.borrow_mut();
                if pool_guard.len() < BATCH_POOL_MAX && committed_batch.capacity() <= 4096 {
                    pool_guard.push(committed_batch);
                }
            });

            // Yield so spawn_local WAL waiters, HTTP/2 drivers, and SMPP futures are never starved.
            tokio::task::yield_now().await;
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

        if shutdown.load(Ordering::Acquire) {
            break;
        }
    }
}
