//! Asynchronous non-blocking ClickHouse telemetry pipeline.
//! Uses a bounded `try_send` channel so slow/unavailable ClickHouse never stalls the hot path.
//! A dedicated background thread flushes batches every 1 second or 10,000 events.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Lightweight telemetry event emitted on every FSM state transition.
#[derive(Debug, Clone)]
pub struct TelemetryEvent {
    pub message_id: String,
    pub campaign_id: &'static str,
    pub client_id: &'static str,
    pub msisdn_hash: u64,
    pub channel: &'static str,
    pub status: &'static str,
    pub latency_us: u32,
    pub timestamp_ms: u64,
}

impl TelemetryEvent {
    #[inline]
    pub fn now_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }
}

/// Non-blocking telemetry collector with a dedicated background bulk-insert thread.
#[derive(Debug)]
pub struct TelemetryCollector {
    tx: Option<mpsc::SyncSender<TelemetryEvent>>,
    pub emitted: AtomicU64,
    pub flushed: AtomicU64,
    pub dropped: AtomicU64,
    pub flush_errors: AtomicU64,
}

impl TelemetryCollector {
    /// Creates a no-op collector (when ClickHouse is not configured).
    pub fn noop() -> Arc<Self> {
        Arc::new(Self {
            tx: None,
            emitted: AtomicU64::new(0),
            flushed: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            flush_errors: AtomicU64::new(0),
        })
    }

    /// Starts a dedicated background flusher targeting `clickhouse_host_port` (e.g. `127.0.0.1:8123`).
    pub fn start(clickhouse_host_port: String, user: String, password: String) -> Arc<Self> {
        let (tx, rx) = mpsc::sync_channel::<TelemetryEvent>(65_536);
        let collector = Arc::new(Self {
            tx: Some(tx),
            emitted: AtomicU64::new(0),
            flushed: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            flush_errors: AtomicU64::new(0),
        });

        let bg = Arc::clone(&collector);
        let handle = thread::Builder::new()
            .name("clickhouse-flusher".into())
            .spawn(move || {
                run_flusher_loop(rx, clickhouse_host_port, user, password, bg);
            })
            .expect("failed to spawn clickhouse-flusher thread");

        // Store JoinHandle? Since Arc<Self> is shared, we detach cleanly on process exit
        // or keep it running as a daemon thread.
        let _ = handle;
        collector
    }

    /// Returns `true` when an async ClickHouse flusher is configured.
    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.tx.is_some()
    }

    /// Emits an event without blocking. Drops the event if the buffer is full.
    #[inline]
    pub fn emit(&self, ev: TelemetryEvent) {
        let Some(ref tx) = self.tx else {
            return;
        };
        match tx.try_send(ev) {
            Ok(()) => {
                self.emitted.fetch_add(1, Ordering::Relaxed);
            }
            Err(_) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

fn format_tsv_batch(batch: &[TelemetryEvent], out: &mut Vec<u8>) {
    out.clear();
    for ev in batch {
        use std::io::Write as _;
        let secs = ev.timestamp_ms / 1000;
        let ms = ev.timestamp_ms % 1000;
        let _ = writeln!(
            out,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}.{:03}",
            ev.message_id,
            ev.campaign_id,
            ev.client_id,
            ev.msisdn_hash,
            ev.channel,
            ev.status,
            ev.latency_us,
            secs,
            ms
        );
    }
}

fn post_clickhouse_tsv(
    host_port: &str,
    user: &str,
    password: &str,
    body: &[u8],
) -> std::io::Result<()> {
    let mut stream = TcpStream::connect(host_port)?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;

    let req_head = format!(
        "POST /?query=INSERT%20INTO%20motor_rcs.message_events%20FORMAT%20TabSeparated HTTP/1.1\r\n\
         Host: {host_port}\r\n\
         X-ClickHouse-User: {user}\r\n\
         X-ClickHouse-Key: {password}\r\n\
         Content-Type: text/tab-separated-values\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(req_head.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()?;

    let mut resp = [0u8; 256];
    let n = stream.read(&mut resp)?;
    let head = std::str::from_utf8(&resp[..n]).unwrap_or("");
    if !head.starts_with("HTTP/1.1 200") && !head.starts_with("HTTP/1.0 200") {
        return Err(std::io::Error::other(format!(
            "ClickHouse HTTP error: {}",
            head.lines().next().unwrap_or("unknown")
        )));
    }
    Ok(())
}

fn run_flusher_loop(
    rx: mpsc::Receiver<TelemetryEvent>,
    host_port: String,
    user: String,
    password: String,
    collector: Arc<TelemetryCollector>,
) {
    const MAX_BATCH: usize = 10_000;
    const FLUSH_INTERVAL: Duration = Duration::from_secs(1);

    let mut batch = Vec::with_capacity(MAX_BATCH);
    let mut tsv_buf = Vec::with_capacity(1024 * 1024);
    let mut last_flush = Instant::now();

    loop {
        let timeout = FLUSH_INTERVAL.saturating_sub(last_flush.elapsed());
        match rx.recv_timeout(timeout) {
            Ok(ev) => {
                batch.push(ev);
                while batch.len() < MAX_BATCH {
                    match rx.try_recv() {
                        Ok(more) => batch.push(more),
                        Err(_) => break,
                    }
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }

        if !batch.is_empty() && (batch.len() >= MAX_BATCH || last_flush.elapsed() >= FLUSH_INTERVAL)
        {
            format_tsv_batch(&batch, &mut tsv_buf);
            match post_clickhouse_tsv(&host_port, &user, &password, &tsv_buf) {
                Ok(()) => {
                    collector
                        .flushed
                        .fetch_add(batch.len() as u64, Ordering::Relaxed);
                }
                Err(err) => {
                    collector.flush_errors.fetch_add(1, Ordering::Relaxed);
                    tracing::debug!(error = %err, "ClickHouse bulk insert failed (non-fatal)");
                }
            }
            batch.clear();
            last_flush = Instant::now();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_tsv_batch_correctly() {
        let ev = TelemetryEvent {
            message_id: "msg-1".into(),
            campaign_id: "camp-default",
            client_id: "default",
            msisdn_hash: 12345,
            channel: "RCS",
            status: "QUEUED",
            latency_us: 250,
            timestamp_ms: 1_700_000_000_123,
        };
        let mut buf = Vec::new();
        format_tsv_batch(&[ev], &mut buf);
        let s = String::from_utf8(buf).unwrap();
        assert_eq!(
            s,
            "msg-1\tcamp-default\tdefault\t12345\tRCS\tQUEUED\t250\t1700000000.123\n"
        );
    }

    #[test]
    fn noop_collector_never_blocks() {
        let c = TelemetryCollector::noop();
        c.emit(TelemetryEvent {
            message_id: "m".into(),
            campaign_id: "c",
            client_id: "d",
            msisdn_hash: 1,
            channel: "RCS",
            status: "QUEUED",
            latency_us: 10,
            timestamp_ms: 1000,
        });
        assert_eq!(c.emitted.load(Ordering::Relaxed), 0);
    }
}
