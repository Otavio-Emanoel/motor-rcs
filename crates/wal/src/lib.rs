//! Append-only Write-Ahead Log (WAL) with 64 KB LZ4-compressed blocks and
//! asynchronous Group Commit (`sync_data` every 5 ms or 500 records).

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::sync::watch;

/// Magic header identifying each compressed WAL block on disk.
const BLOCK_MAGIC: [u8; 4] = *b"MWAL";
/// Block header size: magic (4) + uncompressed_len (4) + compressed_len (4) + record_count (4).
const BLOCK_HEADER_SIZE: usize = 16;

/// Tag prefix marking a pending outbound message record in the WAL.
pub const WAL_TAG_PENDING: &[u8] = b"P\0";
/// Tag prefix marking a completed outbound message record in the WAL.
pub const WAL_TAG_COMPLETED: &[u8] = b"D\0";

/// Uncompleted outbound message recovered during WAL crash replay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingWalRecord {
    pub msg_id: String,
    pub msisdn: String,
    pub payload: Bytes,
}

/// Encodes a pending outbound WAL record:
/// `b"P\0" + msg_id_len(u16 LE) + msg_id + msisdn_len(u16 LE) + msisdn + payload`.
pub fn encode_pending(msg_id: &str, msisdn: &str, payload: &[u8]) -> Bytes {
    let msg_id_bytes = msg_id.as_bytes();
    let msisdn_bytes = msisdn.as_bytes();
    let msg_id_len = u16::try_from(msg_id_bytes.len())
        .expect("WAL msg_id length exceeds u16::MAX bytes");
    let msisdn_len = u16::try_from(msisdn_bytes.len())
        .expect("WAL msisdn length exceeds u16::MAX bytes");

    let total = WAL_TAG_PENDING.len()
        + 2
        + msg_id_bytes.len()
        + 2
        + msisdn_bytes.len()
        + payload.len();
    let mut buf = Vec::with_capacity(total);
    buf.extend_from_slice(WAL_TAG_PENDING);
    buf.extend_from_slice(&msg_id_len.to_le_bytes());
    buf.extend_from_slice(msg_id_bytes);
    buf.extend_from_slice(&msisdn_len.to_le_bytes());
    buf.extend_from_slice(msisdn_bytes);
    buf.extend_from_slice(payload);
    Bytes::from(buf)
}

/// Encodes a completion tombstone record in the WAL:
/// `b"D\0" + msg_id_len(u16 LE) + msg_id`.
pub fn encode_completed(msg_id: &str) -> Bytes {
    let msg_id_bytes = msg_id.as_bytes();
    let msg_id_len = u16::try_from(msg_id_bytes.len())
        .expect("WAL msg_id length exceeds u16::MAX bytes");

    let total = WAL_TAG_COMPLETED.len() + 2 + msg_id_bytes.len();
    let mut buf = Vec::with_capacity(total);
    buf.extend_from_slice(WAL_TAG_COMPLETED);
    buf.extend_from_slice(&msg_id_len.to_le_bytes());
    buf.extend_from_slice(msg_id_bytes);
    Bytes::from(buf)
}

fn decode_pending(raw: &[u8]) -> Option<PendingWalRecord> {
    let rest = raw.strip_prefix(WAL_TAG_PENDING)?;
    if rest.len() < 2 {
        return None;
    }
    let msg_id_len = u16::from_le_bytes([rest[0], rest[1]]) as usize;
    let rest = rest.get(2..)?;
    if rest.len() < msg_id_len + 2 {
        return None;
    }
    let msg_id = std::str::from_utf8(&rest[..msg_id_len]).ok()?.to_string();
    let rest = &rest[msg_id_len..];
    let msisdn_len = u16::from_le_bytes([rest[0], rest[1]]) as usize;
    let rest = rest.get(2..)?;
    if rest.len() < msisdn_len {
        return None;
    }
    let msisdn = std::str::from_utf8(&rest[..msisdn_len]).ok()?.to_string();
    let payload = Bytes::copy_from_slice(&rest[msisdn_len..]);
    Some(PendingWalRecord {
        msg_id,
        msisdn,
        payload,
    })
}

fn decode_completed(raw: &[u8]) -> Option<String> {
    let rest = raw.strip_prefix(WAL_TAG_COMPLETED)?;
    if rest.len() < 2 {
        return None;
    }
    let msg_id_len = u16::from_le_bytes([rest[0], rest[1]]) as usize;
    let rest = rest.get(2..)?;
    if rest.len() != msg_id_len {
        return None;
    }
    std::str::from_utf8(rest).ok().map(str::to_string)
}

/// Configuration for [`WalWriter`].
#[derive(Debug, Clone)]
pub struct WalConfig {
    /// Target uncompressed block buffer size in bytes (default: 64 KB).
    pub block_size: usize,
    /// Maximum records accumulated before forcing a group commit (default: 500).
    pub max_batch_records: usize,
    /// Maximum time to wait before flushing an incomplete batch (default: 5 ms).
    pub flush_interval: Duration,
    /// Whether to call `File::sync_data` on each group commit (default: true).
    pub sync_on_flush: bool,
}

impl Default for WalConfig {
    fn default() -> Self {
        Self {
            block_size: 64 * 1024,
            max_batch_records: 500,
            flush_interval: Duration::from_millis(5),
            sync_on_flush: true,
        }
    }
}

/// Snapshot of WAL writer metrics.
#[derive(Debug, Clone, Copy, Default)]
pub struct WalStats {
    pub records_written: u64,
    pub blocks_written: u64,
    pub raw_bytes_written: u64,
    pub compressed_bytes_written: u64,
    pub fsync_count: u64,
}

struct SharedStats {
    records_written: AtomicU64,
    blocks_written: AtomicU64,
    raw_bytes_written: AtomicU64,
    compressed_bytes_written: AtomicU64,
    fsync_count: AtomicU64,
}

impl SharedStats {
    fn new() -> Self {
        Self {
            records_written: AtomicU64::new(0),
            blocks_written: AtomicU64::new(0),
            raw_bytes_written: AtomicU64::new(0),
            compressed_bytes_written: AtomicU64::new(0),
            fsync_count: AtomicU64::new(0),
        }
    }

    fn snapshot(&self) -> WalStats {
        WalStats {
            records_written: self.records_written.load(Ordering::Relaxed),
            blocks_written: self.blocks_written.load(Ordering::Relaxed),
            raw_bytes_written: self.raw_bytes_written.load(Ordering::Relaxed),
            compressed_bytes_written: self.compressed_bytes_written.load(Ordering::Relaxed),
            fsync_count: self.fsync_count.load(Ordering::Relaxed),
        }
    }
}

enum WalCommand {
    Record { seq: u64, data: Bytes },
    Flush { seq: u64 },
    Shutdown,
}

/// Asynchronous append-only WAL writer backed by a dedicated I/O thread
/// performing 64 KB LZ4 block compression and Group Commit.
pub struct WalWriter {
    tx: mpsc::SyncSender<WalCommand>,
    next_seq: AtomicU64,
    committed_rx: watch::Receiver<u64>,
    io_error: Arc<AtomicBool>,
    stats: Arc<SharedStats>,
    path: PathBuf,
    worker: Option<JoinHandle<()>>,
}

impl WalWriter {
    /// Opens or creates a WAL file at `path` and starts the background group-commit thread.
    pub fn open(path: impl AsRef<Path>, config: WalConfig) -> io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }

        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        let (tx, rx) = mpsc::sync_channel::<WalCommand>(16_384);
        let (committed_tx, committed_rx) = watch::channel(0u64);
        let io_error = Arc::new(AtomicBool::new(false));
        let stats = Arc::new(SharedStats::new());

        let worker_err = Arc::clone(&io_error);
        let worker_stats = Arc::clone(&stats);
        let worker_name = format!(
            "wal-writer-{}",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("shard")
        );

        let worker = thread::Builder::new()
            .name(worker_name)
            .spawn(move || {
                run_wal_loop(file, config, rx, committed_tx, worker_err, worker_stats);
            })?;

        Ok(Self {
            tx,
            next_seq: AtomicU64::new(1),
            committed_rx,
            io_error,
            stats,
            path,
            worker: Some(worker),
        })
    }

    /// Appends a record to the WAL and awaits until its group commit has been persisted.
    pub async fn append(&self, record: &[u8]) -> io::Result<()> {
        let seq = self.enqueue(record)?;
        self.wait_committed(seq).await
    }

    /// Enqueues a record into the WAL pipeline without waiting for disk persistence.
    /// Returns the sequence number that can be passed to [`WalWriter::wait_committed`].
    pub fn enqueue(&self, record: &[u8]) -> io::Result<u64> {
        self.enqueue_bytes(Bytes::copy_from_slice(record))
    }

    /// Zero-copy enqueue of an already-allocated [`Bytes`] record (avoids `Vec<u8>` alloc per msg).
    #[inline]
    pub fn enqueue_bytes(&self, data: Bytes) -> io::Result<u64> {
        if self.io_error.load(Ordering::Acquire) {
            return Err(io::Error::other(
                "WAL background writer encountered an I/O error",
            ));
        }
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        self.tx
            .send(WalCommand::Record { seq, data })
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "WAL writer thread exited"))?;
        Ok(seq)
    }

    /// Waits until all records up to `seq` have been flushed and synced to disk.
    pub async fn wait_committed(&self, seq: u64) -> io::Result<()> {
        let mut rx = self.committed_rx.clone();
        while *rx.borrow_and_update() < seq {
            if self.io_error.load(Ordering::Acquire) {
                return Err(io::Error::other(
                    "WAL background writer encountered an I/O error",
                ));
            }
            if rx.changed().await.is_err() {
                if *rx.borrow() >= seq {
                    break;
                }
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "WAL writer channel closed",
                ));
            }
        }
        if self.io_error.load(Ordering::Acquire) {
            return Err(io::Error::other(
                "WAL background writer encountered an I/O error",
            ));
        }
        Ok(())
    }

    /// Forces an immediate flush of all currently buffered records.
    pub async fn flush(&self) -> io::Result<()> {
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        self.tx
            .send(WalCommand::Flush { seq })
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "WAL writer thread exited"))?;
        self.wait_committed(seq).await
    }

    /// Returns a snapshot of WAL throughput and compression statistics.
    pub fn stats(&self) -> WalStats {
        self.stats.snapshot()
    }

    /// Returns the path of the WAL file.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for WalWriter {
    fn drop(&mut self) {
        let _ = self.tx.send(WalCommand::Shutdown);
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

struct BatchBuffers {
    raw: Vec<u8>,
    compressed: Vec<u8>,
    record_count: u32,
    highest_seq: u64,
    batch_started: Option<Instant>,
}

impl BatchBuffers {
    fn new(block_size: usize) -> Self {
        let max_compressed = lz4_flex::block::get_maximum_output_size(block_size);
        Self {
            raw: Vec::with_capacity(block_size + 4096),
            compressed: vec![0u8; max_compressed],
            record_count: 0,
            highest_seq: 0,
            batch_started: None,
        }
    }

    fn push_record(&mut self, seq: u64, data: &[u8]) {
        if self.batch_started.is_none() {
            self.batch_started = Some(Instant::now());
        }
        let len = data.len() as u32;
        self.raw.extend_from_slice(&len.to_le_bytes());
        self.raw.extend_from_slice(data);
        self.record_count += 1;
        if seq > self.highest_seq {
            self.highest_seq = seq;
        }
    }

    fn reset(&mut self) {
        self.raw.clear();
        self.record_count = 0;
        self.batch_started = None;
    }
}

fn flush_batch(
    writer: &mut BufWriter<File>,
    bufs: &mut BatchBuffers,
    sync_on_flush: bool,
    committed_tx: &watch::Sender<u64>,
    stats: &SharedStats,
) -> io::Result<()> {
    if !bufs.raw.is_empty() {
        let max_out = lz4_flex::block::get_maximum_output_size(bufs.raw.len());
        if bufs.compressed.len() < max_out {
            bufs.compressed.resize(max_out, 0);
        }

        let compressed_len = lz4_flex::block::compress_into(&bufs.raw, &mut bufs.compressed)
            .map_err(|e| io::Error::other(format!("LZ4 compress error: {e}")))?;

        let raw_len = bufs.raw.len() as u32;
        let comp_len = compressed_len as u32;
        let rec_count = bufs.record_count;

        let mut header = [0u8; BLOCK_HEADER_SIZE];
        header[0..4].copy_from_slice(&BLOCK_MAGIC);
        header[4..8].copy_from_slice(&raw_len.to_le_bytes());
        header[8..12].copy_from_slice(&comp_len.to_le_bytes());
        header[12..16].copy_from_slice(&rec_count.to_le_bytes());

        writer.write_all(&header)?;
        writer.write_all(&bufs.compressed[..compressed_len])?;
        writer.flush()?;

        if sync_on_flush {
            writer.get_ref().sync_data()?;
            stats.fsync_count.fetch_add(1, Ordering::Relaxed);
        }

        stats
            .records_written
            .fetch_add(rec_count as u64, Ordering::Relaxed);
        stats.blocks_written.fetch_add(1, Ordering::Relaxed);
        stats
            .raw_bytes_written
            .fetch_add(raw_len as u64, Ordering::Relaxed);
        stats
            .compressed_bytes_written
            .fetch_add((BLOCK_HEADER_SIZE + compressed_len) as u64, Ordering::Relaxed);

        bufs.reset();
    }

    if bufs.highest_seq > *committed_tx.borrow() {
        let _ = committed_tx.send(bufs.highest_seq);
    }

    Ok(())
}

fn run_wal_loop(
    file: File,
    config: WalConfig,
    rx: mpsc::Receiver<WalCommand>,
    committed_tx: watch::Sender<u64>,
    io_error: Arc<AtomicBool>,
    stats: Arc<SharedStats>,
) {
    let mut writer = BufWriter::with_capacity(config.block_size + BLOCK_HEADER_SIZE, file);
    let mut bufs = BatchBuffers::new(config.block_size);

    loop {
        let timeout = match bufs.batch_started {
            Some(started) => config.flush_interval.saturating_sub(started.elapsed()),
            None => config.flush_interval,
        };

        let cmd = if bufs.batch_started.is_some() {
            match rx.recv_timeout(timeout) {
                Ok(c) => Some(c),
                Err(mpsc::RecvTimeoutError::Timeout) => None,
                Err(mpsc::RecvTimeoutError::Disconnected) => Some(WalCommand::Shutdown),
            }
        } else {
            match rx.recv() {
                Ok(c) => Some(c),
                Err(_) => Some(WalCommand::Shutdown),
            }
        };

        let mut should_flush = false;
        let mut shutdown = false;

        match cmd {
            Some(WalCommand::Record { seq, data }) => {
                bufs.push_record(seq, &data);
                // Drain any immediately available records without blocking to maximize batching.
                while bufs.raw.len() < config.block_size
                    && (bufs.record_count as usize) < config.max_batch_records
                {
                    match rx.try_recv() {
                        Ok(WalCommand::Record { seq: s, data: d }) => {
                            bufs.push_record(s, &d);
                        }
                        Ok(WalCommand::Flush { seq: s }) => {
                            if s > bufs.highest_seq {
                                bufs.highest_seq = s;
                            }
                            should_flush = true;
                            break;
                        }
                        Ok(WalCommand::Shutdown) => {
                            shutdown = true;
                            should_flush = true;
                            break;
                        }
                        Err(_) => break,
                    }
                }

                if bufs.raw.len() >= config.block_size
                    || (bufs.record_count as usize) >= config.max_batch_records
                {
                    should_flush = true;
                }
            }
            Some(WalCommand::Flush { seq }) => {
                if seq > bufs.highest_seq {
                    bufs.highest_seq = seq;
                }
                should_flush = true;
            }
            Some(WalCommand::Shutdown) => {
                shutdown = true;
                should_flush = true;
            }
            None => {
                // Flush interval elapsed
                should_flush = true;
            }
        }

        if should_flush {
            if let Err(err) = flush_batch(
                &mut writer,
                &mut bufs,
                config.sync_on_flush,
                &committed_tx,
                &stats,
            ) {
                tracing::error!(error = %err, "WAL flush failed");
                io_error.store(true, Ordering::Release);
                break;
            }
        }

        if shutdown {
            break;
        }
    }
}

/// Sequential reader for verifying and replaying compressed WAL blocks.
pub struct WalReader {
    file: File,
}

impl WalReader {
    /// Opens an existing WAL file for sequential reading.
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let file = File::open(path)?;
        Ok(Self { file })
    }

    /// Reads and decompresses all records stored in the WAL file.
    pub fn read_all_records(&mut self) -> io::Result<Vec<Vec<u8>>> {
        let mut records = Vec::new();
        let mut header = [0u8; BLOCK_HEADER_SIZE];
        let mut compressed = Vec::new();
        let mut decompressed = Vec::new();

        loop {
            match self.file.read_exact(&mut header) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(e),
            }

            if header[0..4] != BLOCK_MAGIC {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid WAL block magic",
                ));
            }

            let raw_len = u32::from_le_bytes([header[4], header[5], header[6], header[7]]) as usize;
            let comp_len =
                u32::from_le_bytes([header[8], header[9], header[10], header[11]]) as usize;
            let rec_count =
                u32::from_le_bytes([header[12], header[13], header[14], header[15]]) as usize;

            compressed.resize(comp_len, 0);
            self.file.read_exact(&mut compressed)?;

            decompressed.resize(raw_len, 0);
            let actual = lz4_flex::block::decompress_into(&compressed, &mut decompressed)
                .map_err(|e| {
                    io::Error::new(io::ErrorKind::InvalidData, format!("LZ4 decompress error: {e}"))
                })?;

            if actual != raw_len {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "decompressed block size mismatch",
                ));
            }

            let mut offset = 0usize;
            for _ in 0..rec_count {
                if offset + 4 > actual {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "truncated record length in WAL block",
                    ));
                }
                let len = u32::from_le_bytes([
                    decompressed[offset],
                    decompressed[offset + 1],
                    decompressed[offset + 2],
                    decompressed[offset + 3],
                ]) as usize;
                offset += 4;
                if offset + len > actual {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "truncated record payload in WAL block",
                    ));
                }
                records.push(decompressed[offset..offset + len].to_vec());
                offset += len;
            }
        }

        Ok(records)
    }

    /// Replays framed lifecycle records and returns all uncompleted pending
    /// records in their original enqueue order. Legacy raw records that do not
    /// carry a valid pending/completed frame tag are silently ignored.
    pub fn replay_pending(&mut self) -> io::Result<Vec<PendingWalRecord>> {
        let records = self.read_all_records()?;
        let mut pending: HashMap<String, (usize, PendingWalRecord)> = HashMap::new();
        let mut next_order = 0usize;

        for raw in records {
            if raw.starts_with(WAL_TAG_PENDING) {
                if let Some(rec) = decode_pending(&raw) {
                    let key = rec.msg_id.clone();
                    match pending.get_mut(&key) {
                        Some((_, existing)) => {
                            *existing = rec;
                        }
                        None => {
                            pending.insert(key, (next_order, rec));
                            next_order += 1;
                        }
                    }
                }
            } else if raw.starts_with(WAL_TAG_COMPLETED) {
                if let Some(msg_id) = decode_completed(&raw) {
                    pending.remove(&msg_id);
                }
            }
        }

        let mut remaining: Vec<(usize, PendingWalRecord)> = pending.into_values().collect();
        remaining.sort_by_key(|(order, _)| *order);
        Ok(remaining.into_iter().map(|(_, rec)| rec).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_wal_path(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("motor_rcs_wal_{name}_{nanos}.wal"))
    }

    #[tokio::test]
    async fn write_and_read_compressed_records() {
        let path = temp_wal_path("roundtrip");
        let config = WalConfig {
            sync_on_flush: false,
            ..Default::default()
        };

        let writer = WalWriter::open(&path, config).unwrap();
        let payloads: Vec<Vec<u8>> = (0..120)
            .map(|i| format!(r#"{{"id":{i},"msisdn":"+551199999{:04}","body":"hello rcs"}}"#, i).into_bytes())
            .collect();

        let mut last_seq = 0;
        for p in &payloads {
            last_seq = writer.enqueue(p).unwrap();
        }
        writer.wait_committed(last_seq).await.unwrap();
        writer.flush().await.unwrap();

        let stats = writer.stats();
        assert_eq!(stats.records_written, 120);
        assert!(stats.compressed_bytes_written < stats.raw_bytes_written);
        drop(writer);

        let mut reader = WalReader::open(&path).unwrap();
        let recovered = reader.read_all_records().unwrap();
        assert_eq!(recovered, payloads);

        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn group_commit_triggers_on_500_records() {
        let path = temp_wal_path("batch500");
        let config = WalConfig {
            block_size: 1024 * 1024, // keep block_size large so 500-record limit triggers first
            max_batch_records: 500,
            flush_interval: Duration::from_secs(10),
            sync_on_flush: false,
        };

        let writer = WalWriter::open(&path, config).unwrap();
        let mut last_seq = 0;
        for i in 0..500 {
            let payload = format!("msg-{i:04}");
            last_seq = writer.enqueue(payload.as_bytes()).unwrap();
        }

        // Should commit immediately upon hitting 500 records, well before 10s interval
        tokio::time::timeout(Duration::from_millis(500), writer.wait_committed(last_seq))
            .await
            .expect("group commit did not trigger on 500 records")
            .unwrap();

        let stats = writer.stats();
        assert_eq!(stats.records_written, 500);
        assert_eq!(stats.blocks_written, 1);
        drop(writer);

        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn group_commit_triggers_on_64kb_block() {
        let path = temp_wal_path("block64k");
        let config = WalConfig {
            block_size: 64 * 1024,
            max_batch_records: 10_000,
            flush_interval: Duration::from_secs(10),
            sync_on_flush: false,
        };

        let writer = WalWriter::open(&path, config).unwrap();
        let chunk = vec![b'A'; 1024];
        let mut last_seq = 0;
        for _ in 0..64 {
            last_seq = writer.enqueue(&chunk).unwrap();
        }

        tokio::time::timeout(Duration::from_millis(500), writer.wait_committed(last_seq))
            .await
            .expect("group commit did not trigger on 64 KB block")
            .unwrap();

        assert!(writer.stats().blocks_written >= 1);
        drop(writer);

        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn replay_pending_returns_empty_when_all_completed() {
        let path = temp_wal_path("replay_empty");
        let config = WalConfig {
            sync_on_flush: false,
            ..Default::default()
        };

        let writer = WalWriter::open(&path, config).unwrap();
        writer
            .enqueue_bytes(encode_pending("m1", "+5511999990001", b"payload-1"))
            .unwrap();
        writer
            .enqueue_bytes(encode_pending("m2", "+5511999990002", b"payload-2"))
            .unwrap();
        writer.enqueue_bytes(encode_completed("m1")).unwrap();
        writer.enqueue_bytes(encode_completed("m2")).unwrap();
        writer.flush().await.unwrap();
        drop(writer);

        let mut reader = WalReader::open(&path).unwrap();
        let pending = reader.replay_pending().unwrap();
        assert!(pending.is_empty());

        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn replay_pending_recovers_only_uncompleted_in_order() {
        let path = temp_wal_path("replay_order");
        let config = WalConfig {
            sync_on_flush: false,
            ..Default::default()
        };

        let writer = WalWriter::open(&path, config).unwrap();
        writer
            .enqueue_bytes(encode_pending("m1", "+5511999990001", b"p1"))
            .unwrap();
        writer
            .enqueue_bytes(encode_pending("m2", "+5511999990002", b"p2"))
            .unwrap();
        writer
            .enqueue_bytes(encode_pending("m3", "+5511999990003", b"p3"))
            .unwrap();
        writer.enqueue_bytes(encode_completed("m2")).unwrap();
        writer
            .enqueue_bytes(encode_pending("m4", "+5511999990004", b"p4"))
            .unwrap();
        writer.enqueue_bytes(encode_completed("m1")).unwrap();
        writer.flush().await.unwrap();
        drop(writer);

        let mut reader = WalReader::open(&path).unwrap();
        let pending = reader.replay_pending().unwrap();
        assert_eq!(
            pending,
            vec![
                PendingWalRecord {
                    msg_id: "m3".into(),
                    msisdn: "+5511999990003".into(),
                    payload: Bytes::from_static(b"p3"),
                },
                PendingWalRecord {
                    msg_id: "m4".into(),
                    msisdn: "+5511999990004".into(),
                    payload: Bytes::from_static(b"p4"),
                },
            ]
        );

        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn replay_pending_ignores_legacy_raw_records() {
        let path = temp_wal_path("replay_mixed");
        let config = WalConfig {
            sync_on_flush: false,
            ..Default::default()
        };

        let writer = WalWriter::open(&path, config).unwrap();
        writer.enqueue(br#"{"legacy":true,"id":1}"#).unwrap();
        writer
            .enqueue_bytes(encode_pending("m1", "+5511999990010", b"hello"))
            .unwrap();
        writer.enqueue(b"raw-bytes-not-framed").unwrap();
        // Truncated record coincidentally starting with WAL_TAG_PENDING must be ignored.
        writer.enqueue(b"P\0\x05\0a").unwrap();
        // Non-matching length record coincidentally starting with WAL_TAG_COMPLETED must be ignored.
        writer.enqueue(b"D\0\x02\0m1extra").unwrap();
        writer
            .enqueue_bytes(encode_pending("m2", "+5511999990020", b"world"))
            .unwrap();
        writer.enqueue_bytes(encode_completed("m1")).unwrap();
        writer.flush().await.unwrap();
        drop(writer);

        let mut reader = WalReader::open(&path).unwrap();
        let pending = reader.replay_pending().unwrap();
        assert_eq!(
            pending,
            vec![PendingWalRecord {
                msg_id: "m2".into(),
                msisdn: "+5511999990020".into(),
                payload: Bytes::from_static(b"world"),
            }]
        );

        let _ = std::fs::remove_file(&path);
    }
}
