//! Pinned Thread-per-Core worker executing a dedicated `current_thread` Tokio
//! runtime, WAL shard, and persistent HTTP/2 RBM dispatch pool.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use bytes::Bytes;
use core_affinity::CoreId;
use tokio::sync::{oneshot, Notify};
use wal::{WalConfig, WalWriter};

use crate::rbm_pool::RbmClientPool;
use crate::ring::LockFreeRingBuffer;

/// Message envelope passed through a worker's lock-free ring buffer.
pub struct QueuedMessage {
    pub payload: Bytes,
    pub wal_ack: oneshot::Sender<Result<(), ()>>,
}

/// Shared metrics for a single worker or the whole engine.
#[derive(Default)]
pub struct EngineMetrics {
    pub accepted: AtomicU64,
    pub dispatched_rbm: AtomicU64,
    pub rbm_errors: AtomicU64,
    pub ring_full: AtomicU64,
    pub wal_errors: AtomicU64,
    pub duplicate_idempotency: AtomicU64,
    pub rate_limited: AtomicU64,
}

/// Handle used by the HTTP/2 edge server to push messages into a worker's ring buffer.
pub struct WorkerHandle {
    pub id: usize,
    ring: Arc<LockFreeRingBuffer<QueuedMessage>>,
    notify: Arc<Notify>,
    shutdown: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl WorkerHandle {
    /// Attempts to enqueue a message into this worker's lock-free ring buffer.
    #[inline]
    pub fn try_enqueue(&self, msg: QueuedMessage) -> Result<(), QueuedMessage> {
        self.ring.try_push(msg)?;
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

async fn run_worker_loop(
    worker_id: usize,
    config: WorkerConfig,
    ring: Arc<LockFreeRingBuffer<QueuedMessage>>,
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

    let mut batch: Vec<QueuedMessage> = Vec::with_capacity(512);

    loop {
        while batch.len() < 512 {
            match ring.try_pop() {
                Some(msg) => batch.push(msg),
                None => break,
            }
        }

        if batch.is_empty() {
            if shutdown.load(Ordering::Acquire) {
                break;
            }
            tokio::select! {
                _ = notify.notified() => {}
                _ = tokio::time::sleep(Duration::from_millis(5)) => {}
            }
            continue;
        }

        let mut max_seq = 0u64;
        let mut wal_ok = true;
        for msg in &batch {
            match wal.enqueue(&msg.payload) {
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
            let committed_batch = std::mem::replace(&mut batch, Vec::with_capacity(512));

            tokio::task::spawn_local(async move {
                let commit_ok = match wal.wait_committed(max_seq).await {
                    Ok(()) => true,
                    Err(err) => {
                        tracing::error!(worker = worker_id, error = %err, "WAL commit failed");
                        false
                    }
                };

                for msg in committed_batch {
                    if commit_ok {
                        let _ = msg.wal_ack.send(Ok(()));
                        m.accepted.fetch_add(1, Ordering::Relaxed);

                        let pool = Arc::clone(&rbm_pool);
                        let m_rbm = Arc::clone(&m);
                        let payload = msg.payload;
                        tokio::task::spawn_local(async move {
                            match pool.dispatch(payload).await {
                                Ok(()) => {
                                    m_rbm.dispatched_rbm.fetch_add(1, Ordering::Relaxed);
                                }
                                Err(err) => {
                                    m_rbm.rbm_errors.fetch_add(1, Ordering::Relaxed);
                                    tracing::debug!(error = %err, "RBM dispatch error");
                                }
                            }
                        });
                    } else {
                        m.wal_errors.fetch_add(1, Ordering::Relaxed);
                        let _ = msg.wal_ack.send(Err(()));
                    }
                }
            });
        } else {
            for msg in batch.drain(..) {
                metrics.wal_errors.fetch_add(1, Ordering::Relaxed);
                let _ = msg.wal_ack.send(Err(()));
            }
        }
    }
}
