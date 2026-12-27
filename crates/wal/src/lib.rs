//! Append-only Write-Ahead Log (WAL) with LZ4-compressed blocks, 64-bit XXH3
//! block integrity checksums (`MWL2`), asynchronous Group Commit (`sync_data`),
//! streaming O(pending) crash recovery with torn-tail salvage, and segment GC.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
#[cfg(target_os = "linux")]
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

use bytes::Bytes;
use tokio::sync::watch;
use xxhash_rust::xxh3::Xxh3;

/// Legacy V1 magic header (16 bytes, read-compatible).
const BLOCK_MAGIC_V1: [u8; 4] = *b"MWAL";
const BLOCK_HEADER_V1_SIZE: usize = 16;

/// V2 magic header with 64-bit XXH3 integrity checksum:
/// magic (4) + raw_len (4) + comp_len (4) + rec_count (4) + checksum_xxh3_64 (8) = 24 bytes.
const BLOCK_MAGIC_V2: [u8; 4] = *b"MWL2";
const BLOCK_HEADER_V2_SIZE: usize = 24;

/// Hard upper bound for a single uncompressed WAL block (guards against corrupt-header OOM panics).
pub const MAX_BLOCK_RAW_BYTES: usize = 16 * 1024 * 1024;
/// Hard upper bound for records in a single WAL block.
const MAX_BLOCK_RECORDS: usize = 1_000_000;
/// Default cap on hydrated idempotency hashes during crash recovery.
pub const DEFAULT_MAX_REPLAY_IDEM_HASHES: usize = 500_000;

/// Tag prefix marking a pending outbound message record in the WAL (V1).
pub const WAL_TAG_PENDING: &[u8] = b"P\0";
/// Tag prefix marking a completed outbound message record in the WAL.
pub const WAL_TAG_COMPLETED: &[u8] = b"D\0";
/// Tag prefix marking a pending outbound message record in the WAL (V2, optional idem hash).
pub const WAL_TAG_PENDING_V2: &[u8] = b"Q\0";

/// Uncompleted outbound message recovered during WAL crash replay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingWalRecord {
    pub msg_id: String,
    pub msisdn: String,
    pub payload: Bytes,
    pub idem_hash: Option<u128>,
}

/// Full replay state recovered from one or more WAL segments.
#[derive(Debug, Clone, Default)]
pub struct WalReplayState {
    pub pending: Vec<PendingWalRecord>,
    pub seen_idem_hashes: Vec<u128>,
    /// `true` if a torn/corrupt trailing block on the active segment was truncated/salvaged.
    pub salvaged_tail: bool,
}

/// Result metadata from scanning a single WAL segment.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SegmentScanResult {
    pub last_valid_offset: u64,
    pub salvaged_tail: bool,
    pub records_read: u64,
    pub blocks_read: u64,
}

#[inline]
fn compute_v2_checksum(header_meta: &[u8; 12], compressed: &[u8]) -> u64 {
    let mut h = Xxh3::new();
    h.update(header_meta);
    h.update(compressed);
    h.digest()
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

/// Encodes a pending outbound WAL record with an optional `Idempotency-Key` hash (V2 when `Some`).
///
/// Format for V2:
/// `b"Q\0" + msg_id_len(u16 LE) + msg_id + msisdn_len(u16 LE) + msisdn + has_idem(u8) + [idem_u128 LE] + payload`.
pub fn encode_pending_with_idem(
    msg_id: &str,
    msisdn: &str,
    idem_hash: Option<u128>,
    payload: &[u8],
) -> Bytes {
    let Some(h) = idem_hash else {
        return encode_pending(msg_id, msisdn, payload);
    };
    let msg_id_bytes = msg_id.as_bytes();
    let msisdn_bytes = msisdn.as_bytes();
    let msg_id_len = u16::try_from(msg_id_bytes.len())
        .expect("WAL msg_id length exceeds u16::MAX bytes");
    let msisdn_len = u16::try_from(msisdn_bytes.len())
        .expect("WAL msisdn length exceeds u16::MAX bytes");

    let total = WAL_TAG_PENDING_V2.len()
        + 2
        + msg_id_bytes.len()
        + 2
        + msisdn_bytes.len()
        + 1
        + 16
        + payload.len();
    let mut buf = Vec::with_capacity(total);
    buf.extend_from_slice(WAL_TAG_PENDING_V2);
    buf.extend_from_slice(&msg_id_len.to_le_bytes());
    buf.extend_from_slice(msg_id_bytes);
    buf.extend_from_slice(&msisdn_len.to_le_bytes());
    buf.extend_from_slice(msisdn_bytes);
    buf.push(1u8);
    buf.extend_from_slice(&h.to_le_bytes());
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
        idem_hash: None,
    })
}

fn decode_pending_v2(raw: &[u8]) -> Option<PendingWalRecord> {
    let rest = raw.strip_prefix(WAL_TAG_PENDING_V2)?;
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
    if rest.len() < msisdn_len + 1 {
        return None;
    }
    let msisdn = std::str::from_utf8(&rest[..msisdn_len]).ok()?.to_string();
    let rest = &rest[msisdn_len..];
    let has_idem = rest[0];
    let rest = &rest[1..];
    let (idem_hash, rest) = match has_idem {
        0 => (None, rest),
        1 => {
            if rest.len() < 16 {
                return None;
            }
            let mut arr = [0u8; 16];
            arr.copy_from_slice(&rest[..16]);
            (Some(u128::from_le_bytes(arr)), &rest[16..])
        }
        _ => return None,
    };
    let payload = Bytes::copy_from_slice(rest);
    Some(PendingWalRecord {
        msg_id,
        msisdn,
        payload,
        idem_hash,
    })
}

fn decode_completed(raw: &[u8]) -> Option<&str> {
    let rest = raw.strip_prefix(WAL_TAG_COMPLETED)?;
    if rest.len() < 2 {
        return None;
    }
    let msg_id_len = u16::from_le_bytes([rest[0], rest[1]]) as usize;
    let rest = rest.get(2..)?;
    if rest.len() != msg_id_len {
        return None;
    }
    std::str::from_utf8(rest).ok()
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
    /// Pre-allocate WAL segment files to this size in bytes using `posix_fallocate` (default: 0 = disabled).
    pub preallocate_bytes: u64,
    /// Rotate to a new sibling segment when the active file reaches this many bytes (default: 0 = disabled).
    pub max_segment_bytes: u64,
}

impl Default for WalConfig {
    fn default() -> Self {
        Self {
            block_size: 64 * 1024,
            max_batch_records: 500,
            flush_interval: Duration::from_millis(5),
            sync_on_flush: true,
            preallocate_bytes: 0,
            max_segment_bytes: 0,
        }
    }
}

fn segment_path(base: &Path, seg_idx: u64) -> PathBuf {
    if seg_idx == 0 {
        base.to_path_buf()
    } else {
        let mut s = base.as_os_str().to_os_string();
        s.push(format!(".seg.{seg_idx:06}"));
        PathBuf::from(s)
    }
}

/// Lists all WAL segments belonging to `base` in strictly ascending segment index order.
/// Segment `0` is `base`; rotated segments are `{base}.seg.000001`, `{base}.seg.000002`, etc.
pub fn list_indexed_segments(base: &Path) -> Vec<(u64, PathBuf)> {
    let mut paths = Vec::new();
    if base.exists() {
        paths.push((0u64, base.to_path_buf()));
    }
    let Some(base_name) = base.file_name().and_then(|n| n.to_str()) else {
        return paths;
    };
    let prefix = format!("{base_name}.seg.");
    let parent = base
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if let Ok(entries) = std::fs::read_dir(parent) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            if let Some(name_str) = name.to_str() {
                if let Some(num_str) = name_str.strip_prefix(&prefix) {
                    if let Ok(idx) = num_str.parse::<u64>() {
                        // Segment 0 is reserved for `base`; ignore malformed `.seg.000000`.
                        if idx >= 1 {
                            paths.push((idx, entry.path()));
                        }
                    }
                }
            }
        }
    }
    paths.sort_by_key(|(idx, _)| *idx);
    paths
}

/// Returns `true` if `base` or any rotated `.seg.XXXXXX` sibling exists on disk.
pub fn has_any_segments(base: &Path) -> bool {
    !list_indexed_segments(base).is_empty()
}

fn sync_parent_dir(path: &Path) {
    #[cfg(unix)]
    {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

fn preallocate_file(file: &File, bytes: u64) {
    if bytes == 0 {
        return;
    }
    #[cfg(target_os = "linux")]
    {
        let len = i64::try_from(bytes).unwrap_or(i64::MAX);
        // Safety: fd belongs to `file` which stays open for the duration of the syscall.
        let rc = unsafe { libc::posix_fallocate(file.as_raw_fd(), 0, len) };
        if rc != 0 {
            tracing::warn!(rc, bytes, "posix_fallocate failed; continuing without preallocation");
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (file, bytes);
    }
}

fn open_wal_segment(
    path: &Path,
    preallocate_bytes: u64,
    sync_dir: bool,
) -> io::Result<(File, u64, bool)> {
    let existed = path.exists();
    let mut file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .open(path)?;

    if !existed && sync_dir {
        sync_parent_dir(path);
    }

    let current_len = file.metadata()?.len();
    if current_len == 0 {
        if preallocate_bytes > 0 {
            preallocate_file(&file, preallocate_bytes);
        }
        file.seek(SeekFrom::Start(0))?;
        return Ok((file, 0, false));
    }

    // Validate all existing blocks (with checksums & bounds) and salvage any torn tail.
    let scan = scan_file_records(&mut file, true, |_| {})?;
    let write_offset = scan.last_valid_offset;

    if scan.salvaged_tail {
        tracing::error!(
            path = %path.display(),
            last_valid_offset = write_offset,
            original_len = current_len,
            "WAL active segment had torn/corrupt tail; truncating and healing before append"
        );
        file.set_len(write_offset)?;
        if preallocate_bytes > write_offset {
            preallocate_file(&file, preallocate_bytes);
        }
        file.sync_all()?;
    } else if preallocate_bytes > current_len {
        preallocate_file(&file, preallocate_bytes);
    }

    file.seek(SeekFrom::Start(write_offset))?;
    Ok((file, write_offset, scan.salvaged_tail))
}

/// Snapshot of WAL writer metrics.
#[derive(Debug, Clone, Copy, Default)]
pub struct WalStats {
    pub records_written: u64,
    pub blocks_written: u64,
    pub raw_bytes_written: u64,
    pub compressed_bytes_written: u64,
    pub fsync_count: u64,
    pub salvaged_tail_blocks: u64,
    pub segments_rotated: u64,
    pub segments_pruned: u64,
}

struct SharedStats {
    records_written: AtomicU64,
    blocks_written: AtomicU64,
    raw_bytes_written: AtomicU64,
    compressed_bytes_written: AtomicU64,
    fsync_count: AtomicU64,
    salvaged_tail_blocks: AtomicU64,
    segments_rotated: AtomicU64,
    segments_pruned: AtomicU64,
}

impl SharedStats {
    fn new() -> Self {
        Self {
            records_written: AtomicU64::new(0),
            blocks_written: AtomicU64::new(0),
            raw_bytes_written: AtomicU64::new(0),
            compressed_bytes_written: AtomicU64::new(0),
            fsync_count: AtomicU64::new(0),
            salvaged_tail_blocks: AtomicU64::new(0),
            segments_rotated: AtomicU64::new(0),
            segments_pruned: AtomicU64::new(0),
        }
    }

    fn snapshot(&self) -> WalStats {
        WalStats {
            records_written: self.records_written.load(Ordering::Relaxed),
            blocks_written: self.blocks_written.load(Ordering::Relaxed),
            raw_bytes_written: self.raw_bytes_written.load(Ordering::Relaxed),
            compressed_bytes_written: self.compressed_bytes_written.load(Ordering::Relaxed),
            fsync_count: self.fsync_count.load(Ordering::Relaxed),
            salvaged_tail_blocks: self.salvaged_tail_blocks.load(Ordering::Relaxed),
            segments_rotated: self.segments_rotated.load(Ordering::Relaxed),
            segments_pruned: self.segments_pruned.load(Ordering::Relaxed),
        }
    }
}

enum WalCommand {
    Record { seq: u64, data: Bytes },
    Batch { seq: u64, records: Vec<Bytes> },
    Flush { seq: u64 },
    Shutdown,
}

/// Asynchronous append-only WAL writer backed by a dedicated I/O thread
/// performing LZ4 block compression, 64-bit XXH3 checksums, and Group Commit.
pub struct WalWriter {
    tx: mpsc::SyncSender<WalCommand>,
    next_seq: AtomicU64,
    committed_rx: watch::Receiver<u64>,
    io_error: Arc<AtomicBool>,
    active_seg_idx: Arc<AtomicU64>,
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

        let existing = list_indexed_segments(&path);
        let mut initial_seg_idx = existing.last().map(|(idx, _)| *idx).unwrap_or(0);
        let active_path = segment_path(&path, initial_seg_idx);
        let (mut file, mut initial_offset, mut salvaged) =
            open_wal_segment(&active_path, config.preallocate_bytes, config.sync_on_flush)?;

        // If the highest existing segment is already at/over max_segment_bytes, open a fresh next segment.
        if config.max_segment_bytes > 0 && initial_offset >= config.max_segment_bytes {
            if config.preallocate_bytes > 0 {
                let _ = file.set_len(initial_offset);
                if config.sync_on_flush {
                    let _ = file.sync_data();
                }
            }
            initial_seg_idx = initial_seg_idx.saturating_add(1);
            let next_path = segment_path(&path, initial_seg_idx);
            let (next_file, next_off, next_salvaged) =
                open_wal_segment(&next_path, config.preallocate_bytes, config.sync_on_flush)?;
            file = next_file;
            initial_offset = next_off;
            salvaged = salvaged || next_salvaged;
        }

        let (tx, rx) = mpsc::sync_channel::<WalCommand>(16_384);
        let (committed_tx, committed_rx) = watch::channel(0u64);
        let io_error = Arc::new(AtomicBool::new(false));
        let active_seg_idx = Arc::new(AtomicU64::new(initial_seg_idx));
        let stats = Arc::new(SharedStats::new());
        if salvaged {
            stats.salvaged_tail_blocks.fetch_add(1, Ordering::Relaxed);
        }

        let worker_err = Arc::clone(&io_error);
        let worker_stats = Arc::clone(&stats);
        let worker_seg = Arc::clone(&active_seg_idx);
        let worker_base = path.clone();
        let worker_name = format!(
            "wal-writer-{}",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("shard")
        );

        let worker = thread::Builder::new()
            .name(worker_name)
            .spawn(move || {
                run_wal_loop(
                    worker_base,
                    initial_seg_idx,
                    initial_offset,
                    file,
                    config,
                    rx,
                    committed_tx,
                    worker_err,
                    worker_seg,
                    worker_stats,
                );
            })?;

        Ok(Self {
            tx,
            next_seq: AtomicU64::new(1),
            committed_rx,
            io_error,
            active_seg_idx,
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

    /// Zero-copy enqueue of an already-allocated [`Bytes`] record.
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

    /// Enqueues an entire batch of records with a single channel transfer (never blocks when
    /// using `try_enqueue_batch`, minimizing worker loop contention).
    #[inline]
    pub fn enqueue_batch(&self, records: Vec<Bytes>) -> io::Result<u64> {
        if records.is_empty() {
            return Ok(self.next_seq.load(Ordering::Relaxed).saturating_sub(1));
        }
        if self.io_error.load(Ordering::Acquire) {
            return Err(io::Error::other(
                "WAL background writer encountered an I/O error",
            ));
        }
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        self.tx
            .send(WalCommand::Batch { seq, records })
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "WAL writer thread exited"))?;
        Ok(seq)
    }

    /// Non-blocking variant of [`WalWriter::enqueue_batch`] returning `WouldBlock` if the
    /// WAL I/O pipeline is saturated so callers never block a `current_thread` event loop.
    #[inline]
    pub fn try_enqueue_batch(&self, records: Vec<Bytes>) -> io::Result<u64> {
        if records.is_empty() {
            return Ok(self.next_seq.load(Ordering::Relaxed).saturating_sub(1));
        }
        if self.io_error.load(Ordering::Acquire) {
            return Err(io::Error::other(
                "WAL background writer encountered an I/O error",
            ));
        }
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        match self.tx.try_send(WalCommand::Batch { seq, records }) {
            Ok(()) => Ok(seq),
            Err(mpsc::TrySendError::Full(_)) => Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "WAL writer channel full",
            )),
            Err(mpsc::TrySendError::Disconnected(_)) => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "WAL writer thread exited",
            )),
        }
    }

    /// Non-blocking single-record enqueue for completion tombstones.
    #[inline]
    pub fn try_enqueue_bytes(&self, data: Bytes) -> io::Result<u64> {
        if self.io_error.load(Ordering::Acquire) {
            return Err(io::Error::other(
                "WAL background writer encountered an I/O error",
            ));
        }
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        match self.tx.try_send(WalCommand::Record { seq, data }) {
            Ok(()) => Ok(seq),
            Err(mpsc::TrySendError::Full(_)) => Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "WAL writer channel full",
            )),
            Err(mpsc::TrySendError::Disconnected(_)) => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "WAL writer thread exited",
            )),
        }
    }

    /// Returns the currently active segment index being written.
    #[inline]
    pub fn active_segment_index(&self) -> u64 {
        self.active_seg_idx.load(Ordering::Acquire)
    }

    /// Deletes sealed WAL segments strictly older than both the active segment and
    /// `min_protected_seg` (lowest segment still holding live pending messages),
    /// provided their file modification time is at least `min_age` old.
    pub fn prune_sealed_segments(
        &self,
        min_age: Duration,
        min_protected_seg: Option<u64>,
    ) -> io::Result<usize> {
        let active = self.active_seg_idx.load(Ordering::Acquire);
        let cutoff = min_protected_seg.map_or(active, |m| m.min(active));
        if cutoff == 0 {
            return Ok(0);
        }
        let now = SystemTime::now();
        let mut pruned = 0usize;
        for (idx, seg_path) in list_indexed_segments(&self.path) {
            if idx >= cutoff {
                continue;
            }
            if !min_age.is_zero() {
                let age_ok = std::fs::metadata(&seg_path)
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|mtime| now.duration_since(mtime).ok())
                    .is_some_and(|age| age >= min_age);
                if !age_ok {
                    continue;
                }
            }
            if std::fs::remove_file(&seg_path).is_ok() {
                pruned += 1;
            }
        }
        if pruned > 0 {
            sync_parent_dir(&self.path);
            self.stats
                .segments_pruned
                .fetch_add(pruned as u64, Ordering::Relaxed);
        }
        Ok(pruned)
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

    /// Returns a snapshot of WAL throughput, compression, and integrity statistics.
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

#[allow(clippy::too_many_arguments)]
fn flush_batch(
    base_path: &Path,
    seg_idx: &mut u64,
    seg_written: &mut u64,
    active_seg_idx: &AtomicU64,
    config: &WalConfig,
    writer: &mut BufWriter<File>,
    bufs: &mut BatchBuffers,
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

        let block_total = (BLOCK_HEADER_V2_SIZE + compressed_len) as u64;
        if config.max_segment_bytes > 0
            && *seg_written > 0
            && seg_written.saturating_add(block_total) > config.max_segment_bytes
        {
            writer.flush()?;
            // Reclaim any unused preallocated space on the sealed segment before syncing.
            if config.preallocate_bytes > 0 {
                writer.get_ref().set_len(*seg_written)?;
            }
            if config.sync_on_flush {
                writer.get_ref().sync_data()?;
            }
            *seg_idx = seg_idx.saturating_add(1);
            let next_path = segment_path(base_path, *seg_idx);
            let (next_file, next_off, _) =
                open_wal_segment(&next_path, config.preallocate_bytes, config.sync_on_flush)?;
            *writer = BufWriter::with_capacity(config.block_size + BLOCK_HEADER_V2_SIZE, next_file);
            *seg_written = next_off;
            active_seg_idx.store(*seg_idx, Ordering::Release);
            stats.segments_rotated.fetch_add(1, Ordering::Relaxed);
        }

        let raw_len = bufs.raw.len() as u32;
        let comp_len = compressed_len as u32;
        let rec_count = bufs.record_count;

        let mut meta = [0u8; 12];
        meta[0..4].copy_from_slice(&raw_len.to_le_bytes());
        meta[4..8].copy_from_slice(&comp_len.to_le_bytes());
        meta[8..12].copy_from_slice(&rec_count.to_le_bytes());
        let checksum = compute_v2_checksum(&meta, &bufs.compressed[..compressed_len]);

        let mut header = [0u8; BLOCK_HEADER_V2_SIZE];
        header[0..4].copy_from_slice(&BLOCK_MAGIC_V2);
        header[4..16].copy_from_slice(&meta);
        header[16..24].copy_from_slice(&checksum.to_le_bytes());

        writer.write_all(&header)?;
        writer.write_all(&bufs.compressed[..compressed_len])?;
        writer.flush()?;
        *seg_written = seg_written.saturating_add(block_total);

        if config.sync_on_flush {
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
            .fetch_add(block_total, Ordering::Relaxed);

        bufs.reset();
    }

    if bufs.highest_seq > *committed_tx.borrow() {
        let _ = committed_tx.send(bufs.highest_seq);
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_wal_loop(
    base_path: PathBuf,
    mut seg_idx: u64,
    mut seg_written: u64,
    file: File,
    config: WalConfig,
    rx: mpsc::Receiver<WalCommand>,
    committed_tx: watch::Sender<u64>,
    io_error: Arc<AtomicBool>,
    active_seg_idx: Arc<AtomicU64>,
    stats: Arc<SharedStats>,
) {
    let mut writer = BufWriter::with_capacity(config.block_size + BLOCK_HEADER_V2_SIZE, file);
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
                drain_pending_commands(&rx, &config, &mut bufs, &mut should_flush, &mut shutdown);
            }
            Some(WalCommand::Batch { seq, records }) => {
                for data in records {
                    bufs.push_record(seq, &data);
                    if bufs.raw.len() >= config.block_size
                        || (bufs.record_count as usize) >= config.max_batch_records
                    {
                        if let Err(err) = flush_batch(
                            &base_path,
                            &mut seg_idx,
                            &mut seg_written,
                            &active_seg_idx,
                            &config,
                            &mut writer,
                            &mut bufs,
                            &committed_tx,
                            &stats,
                        ) {
                            tracing::error!(error = %err, "WAL flush failed");
                            io_error.store(true, Ordering::Release);
                            return;
                        }
                    }
                }
                drain_pending_commands(&rx, &config, &mut bufs, &mut should_flush, &mut shutdown);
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
                should_flush = true;
            }
        }

        if should_flush {
            if let Err(err) = flush_batch(
                &base_path,
                &mut seg_idx,
                &mut seg_written,
                &active_seg_idx,
                &config,
                &mut writer,
                &mut bufs,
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

fn drain_pending_commands(
    rx: &mpsc::Receiver<WalCommand>,
    config: &WalConfig,
    bufs: &mut BatchBuffers,
    should_flush: &mut bool,
    shutdown: &mut bool,
) {
    while bufs.raw.len() < config.block_size
        && (bufs.record_count as usize) < config.max_batch_records
    {
        match rx.try_recv() {
            Ok(WalCommand::Record { seq: s, data: d }) => {
                bufs.push_record(s, &d);
            }
            Ok(WalCommand::Batch { seq: s, records }) => {
                for d in records {
                    bufs.push_record(s, &d);
                }
            }
            Ok(WalCommand::Flush { seq: s }) => {
                if s > bufs.highest_seq {
                    bufs.highest_seq = s;
                }
                *should_flush = true;
                break;
            }
            Ok(WalCommand::Shutdown) => {
                *shutdown = true;
                *should_flush = true;
                break;
            }
            Err(_) => break,
        }
    }

    if bufs.raw.len() >= config.block_size
        || (bufs.record_count as usize) >= config.max_batch_records
    {
        *should_flush = true;
    }
}

/// Validates every record framing inside `decompressed[..actual]` before invoking `on_record`.
fn validate_block_records(buf: &[u8], rec_count: usize) -> bool {
    let mut offset = 0usize;
    for _ in 0..rec_count {
        if offset + 4 > buf.len() {
            return false;
        }
        let len = u32::from_le_bytes([
            buf[offset],
            buf[offset + 1],
            buf[offset + 2],
            buf[offset + 3],
        ]) as usize;
        offset += 4;
        if offset.checked_add(len).is_none_or(|end| end > buf.len()) {
            return false;
        }
        offset += len;
    }
    offset == buf.len()
}

fn scan_file_records<F: FnMut(&[u8])>(
    file: &mut File,
    allow_tail_salvage: bool,
    mut on_record: F,
) -> io::Result<SegmentScanResult> {
    let file_len = file.metadata()?.len();
    file.seek(SeekFrom::Start(0))?;

    let max_comp_bytes = lz4_flex::block::get_maximum_output_size(MAX_BLOCK_RAW_BYTES);
    let mut compressed = Vec::new();
    let mut decompressed = Vec::new();
    let mut result = SegmentScanResult::default();
    let mut offset = 0u64;

    macro_rules! handle_corrupt {
        ($msg:expr) => {{
            if allow_tail_salvage {
                tracing::error!(offset, reason = $msg, "corrupt or torn WAL tail block; salvaging prior committed blocks");
                result.salvaged_tail = true;
                break;
            } else {
                return Err(io::Error::new(io::ErrorKind::InvalidData, $msg));
            }
        }};
    }

    loop {
        if offset >= file_len {
            break;
        }
        let remaining = file_len - offset;
        let mut magic = [0u8; 4];
        if remaining < 4 {
            handle_corrupt!("truncated WAL block magic");
        }
        file.read_exact(&mut magic)?;

        if magic == [0u8; 4] {
            // Trailing zero-filled region produced by posix_fallocate marks logical EOF.
            break;
        }

        let (hdr_size, is_v2) = if magic == BLOCK_MAGIC_V2 {
            (BLOCK_HEADER_V2_SIZE, true)
        } else if magic == BLOCK_MAGIC_V1 {
            (BLOCK_HEADER_V1_SIZE, false)
        } else {
            handle_corrupt!("invalid WAL block magic");
        };

        if remaining < hdr_size as u64 {
            handle_corrupt!("truncated WAL block header");
        }

        let mut meta = [0u8; 12];
        file.read_exact(&mut meta)?;
        let expected_checksum = if is_v2 {
            let mut csum_bytes = [0u8; 8];
            file.read_exact(&mut csum_bytes)?;
            Some(u64::from_le_bytes(csum_bytes))
        } else {
            None
        };

        let raw_len = u32::from_le_bytes([meta[0], meta[1], meta[2], meta[3]]) as usize;
        let comp_len = u32::from_le_bytes([meta[4], meta[5], meta[6], meta[7]]) as usize;
        let rec_count = u32::from_le_bytes([meta[8], meta[9], meta[10], meta[11]]) as usize;

        if raw_len == 0
            || raw_len > MAX_BLOCK_RAW_BYTES
            || comp_len == 0
            || comp_len > max_comp_bytes
            || rec_count > MAX_BLOCK_RECORDS
        {
            handle_corrupt!("WAL block header bounds exceeded");
        }

        let block_total = (hdr_size as u64).saturating_add(comp_len as u64);
        if offset.saturating_add(block_total) > file_len {
            handle_corrupt!("truncated WAL compressed block payload");
        }

        compressed.resize(comp_len, 0);
        if let Err(e) = file.read_exact(&mut compressed) {
            if e.kind() == io::ErrorKind::UnexpectedEof {
                handle_corrupt!("unexpected EOF while reading WAL compressed payload");
            }
            return Err(e);
        }

        if let Some(expected) = expected_checksum {
            let actual_csum = compute_v2_checksum(&meta, &compressed);
            if actual_csum != expected {
                handle_corrupt!("WAL block XXH3 checksum mismatch");
            }
        }

        decompressed.resize(raw_len, 0);
        let actual = match lz4_flex::block::decompress_into(&compressed, &mut decompressed) {
            Ok(n) => n,
            Err(_) => handle_corrupt!("LZ4 decompress error in WAL block"),
        };
        if actual != raw_len {
            handle_corrupt!("decompressed WAL block size mismatch");
        }

        if !validate_block_records(&decompressed[..actual], rec_count) {
            handle_corrupt!("corrupt record framing inside WAL block");
        }

        let mut rec_off = 0usize;
        for _ in 0..rec_count {
            let len = u32::from_le_bytes([
                decompressed[rec_off],
                decompressed[rec_off + 1],
                decompressed[rec_off + 2],
                decompressed[rec_off + 3],
            ]) as usize;
            rec_off += 4;
            on_record(&decompressed[rec_off..rec_off + len]);
            rec_off += len;
        }

        offset = offset.saturating_add(block_total);
        result.last_valid_offset = offset;
        result.blocks_read += 1;
        result.records_read += rec_count as u64;
    }

    Ok(result)
}

/// Sequential reader for verifying and streaming crash-recovery replay of compressed WAL blocks.
pub struct WalReader {
    file: File,
}

impl WalReader {
    /// Opens an existing WAL file for sequential reading.
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let file = File::open(path)?;
        Ok(Self { file })
    }

    /// Streams every record in this WAL segment while reusing a single decompression buffer
    /// (zero per-record heap allocations). When `allow_tail_salvage` is `true`, a torn or
    /// checksum-invalid final block is safely ignored at `last_valid_offset`.
    pub fn for_each_record_checked<F: FnMut(&[u8])>(
        &mut self,
        allow_tail_salvage: bool,
        on_record: F,
    ) -> io::Result<SegmentScanResult> {
        scan_file_records(&mut self.file, allow_tail_salvage, on_record)
    }

    /// Reads and decompresses all records stored in the WAL file (strict mode).
    pub fn read_all_records(&mut self) -> io::Result<Vec<Vec<u8>>> {
        let mut records = Vec::new();
        self.for_each_record_checked(false, |rec| records.push(rec.to_vec()))?;
        Ok(records)
    }

    /// Replays framed lifecycle records across this file using streaming O(live_pending) memory
    /// and returns both uncompleted pending records and seen `Idempotency-Key` hashes.
    pub fn replay_state(&mut self) -> io::Result<WalReplayState> {
        let mut acc = ReplayAccumulator::new(DEFAULT_MAX_REPLAY_IDEM_HASHES);
        let scan = self.for_each_record_checked(true, |raw| acc.apply(raw, true))?;
        Ok(acc.finish(scan.salvaged_tail))
    }

    /// Replays framed lifecycle records across `base_path` and all rotated `.seg.XXXXXX`
    /// sibling files in ascending index order using streaming O(live_pending) RAM.
    /// Sealed non-final segments fail closed on corruption; the final active segment
    /// salvages torn tail writes cleanly.
    pub fn replay_state_from_base(base_path: impl AsRef<Path>) -> io::Result<WalReplayState> {
        Self::replay_state_from_base_with_options(
            base_path,
            None,
            DEFAULT_MAX_REPLAY_IDEM_HASHES,
        )
    }

    /// Streaming multi-segment replay with optional idempotency hydration age window and cap.
    pub fn replay_state_from_base_with_options(
        base_path: impl AsRef<Path>,
        max_idem_age: Option<Duration>,
        max_idem_hashes: usize,
    ) -> io::Result<WalReplayState> {
        let segments = list_indexed_segments(base_path.as_ref());
        let total = segments.len();
        let now = SystemTime::now();
        let mut acc = ReplayAccumulator::new(max_idem_hashes);
        let mut salvaged_any = false;

        for (i, (_idx, seg_path)) in segments.into_iter().enumerate() {
            let is_last = i + 1 == total;
            let hydrate_idem = match max_idem_age {
                None => true,
                Some(max_age) => std::fs::metadata(&seg_path)
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|mtime| now.duration_since(mtime).ok())
                    .is_none_or(|age| age <= max_age),
            };
            let mut reader = WalReader::open(&seg_path)?;
            let scan = reader.for_each_record_checked(is_last, |raw| {
                acc.apply(raw, hydrate_idem);
            })?;
            if scan.salvaged_tail {
                salvaged_any = true;
            }
        }

        Ok(acc.finish(salvaged_any))
    }

    /// Replays framed lifecycle records and returns all uncompleted pending
    /// records in their original enqueue order.
    pub fn replay_pending(&mut self) -> io::Result<Vec<PendingWalRecord>> {
        Ok(self.replay_state()?.pending)
    }
}

struct ReplayAccumulator {
    pending: HashMap<String, (usize, PendingWalRecord)>,
    seen_idem_set: HashSet<u128>,
    seen_idem_queue: VecDeque<u128>,
    max_idem_hashes: usize,
    next_order: usize,
}

impl ReplayAccumulator {
    fn new(max_idem_hashes: usize) -> Self {
        Self {
            pending: HashMap::new(),
            seen_idem_set: HashSet::new(),
            seen_idem_queue: VecDeque::new(),
            max_idem_hashes,
            next_order: 0,
        }
    }

    fn record_idem(&mut self, h: u128) {
        if self.max_idem_hashes == 0 {
            return;
        }
        if self.seen_idem_set.insert(h) {
            if self.seen_idem_queue.len() >= self.max_idem_hashes {
                if let Some(oldest) = self.seen_idem_queue.pop_front() {
                    self.seen_idem_set.remove(&oldest);
                }
            }
            self.seen_idem_queue.push_back(h);
        }
    }

    fn apply(&mut self, raw: &[u8], hydrate_idem: bool) {
        if raw.starts_with(WAL_TAG_PENDING_V2) {
            if let Some(rec) = decode_pending_v2(raw) {
                if hydrate_idem {
                    if let Some(h) = rec.idem_hash {
                        self.record_idem(h);
                    }
                }
                let key = rec.msg_id.clone();
                match self.pending.get_mut(&key) {
                    Some((_, existing)) => {
                        *existing = rec;
                    }
                    None => {
                        self.pending.insert(key, (self.next_order, rec));
                        self.next_order += 1;
                    }
                }
            }
        } else if raw.starts_with(WAL_TAG_PENDING) {
            if let Some(rec) = decode_pending(raw) {
                let key = rec.msg_id.clone();
                match self.pending.get_mut(&key) {
                    Some((_, existing)) => {
                        *existing = rec;
                    }
                    None => {
                        self.pending.insert(key, (self.next_order, rec));
                        self.next_order += 1;
                    }
                }
            }
        } else if raw.starts_with(WAL_TAG_COMPLETED) {
            if let Some(msg_id) = decode_completed(raw) {
                self.pending.remove(msg_id);
            }
        }
    }

    fn finish(self, salvaged_tail: bool) -> WalReplayState {
        let mut remaining: Vec<(usize, PendingWalRecord)> = self.pending.into_values().collect();
        remaining.sort_by_key(|(order, _)| *order);
        WalReplayState {
            pending: remaining.into_iter().map(|(_, rec)| rec).collect(),
            seen_idem_hashes: self.seen_idem_queue.into_iter().collect(),
            salvaged_tail,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::UNIX_EPOCH;

    fn temp_wal_path(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("motor_rcs_wal_{name}_{nanos}.wal"))
    }

    fn cleanup_segments(base: &Path) {
        for (_, p) in list_indexed_segments(base) {
            let _ = std::fs::remove_file(p);
        }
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

        cleanup_segments(&path);
    }

    #[tokio::test]
    async fn group_commit_triggers_on_500_records() {
        let path = temp_wal_path("batch500");
        let config = WalConfig {
            block_size: 1024 * 1024,
            max_batch_records: 500,
            flush_interval: Duration::from_secs(10),
            sync_on_flush: false,
            ..Default::default()
        };

        let writer = WalWriter::open(&path, config).unwrap();
        let mut last_seq = 0;
        for i in 0..500 {
            let payload = format!("msg-{i:04}");
            last_seq = writer.enqueue(payload.as_bytes()).unwrap();
        }

        tokio::time::timeout(Duration::from_millis(500), writer.wait_committed(last_seq))
            .await
            .expect("group commit did not trigger on 500 records")
            .unwrap();

        let stats = writer.stats();
        assert_eq!(stats.records_written, 500);
        assert_eq!(stats.blocks_written, 1);
        drop(writer);

        cleanup_segments(&path);
    }

    #[tokio::test]
    async fn group_commit_triggers_on_64kb_block() {
        let path = temp_wal_path("block64k");
        let config = WalConfig {
            block_size: 64 * 1024,
            max_batch_records: 10_000,
            flush_interval: Duration::from_secs(10),
            sync_on_flush: false,
            ..Default::default()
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

        cleanup_segments(&path);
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

        cleanup_segments(&path);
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
                    idem_hash: None,
                },
                PendingWalRecord {
                    msg_id: "m4".into(),
                    msisdn: "+5511999990004".into(),
                    payload: Bytes::from_static(b"p4"),
                    idem_hash: None,
                },
            ]
        );

        cleanup_segments(&path);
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
        writer.enqueue(b"P\0\x05\0a").unwrap();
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
                idem_hash: None,
            }]
        );

        cleanup_segments(&path);
    }

    #[tokio::test]
    async fn replay_state_hydrates_idem_hashes_with_prealloc_and_rotation() {
        let path = temp_wal_path("v2_prealloc_rot");
        let config = WalConfig {
            block_size: 256,
            max_batch_records: 2,
            flush_interval: Duration::from_millis(5),
            sync_on_flush: false,
            preallocate_bytes: 16 * 1024,
            max_segment_bytes: 128,
        };

        let h1 = 0x1122_3344_5566_7788_99AA_BBCC_DDEE_FF00u128;
        let h2 = 0xCAFE_BABE_DEAD_BEEF_0123_4567_89AB_CDEFu128;

        let writer = WalWriter::open(&path, config).unwrap();
        writer
            .enqueue_bytes(encode_pending_with_idem("m1", "+5511999990001", Some(h1), b"p1"))
            .unwrap();
        writer
            .enqueue_bytes(encode_pending_with_idem("m2", "+5511999990002", Some(h2), b"p2"))
            .unwrap();
        writer.flush().await.unwrap();
        writer.enqueue_bytes(encode_completed("m1")).unwrap();
        writer.flush().await.unwrap();
        drop(writer);

        let reopen_cfg = WalConfig {
            sync_on_flush: false,
            preallocate_bytes: 16 * 1024,
            max_segment_bytes: 128,
            ..Default::default()
        };
        let writer2 = WalWriter::open(&path, reopen_cfg).unwrap();
        writer2
            .enqueue_bytes(encode_pending_with_idem("m3", "+5511999990003", None, b"p3"))
            .unwrap();
        writer2.flush().await.unwrap();
        drop(writer2);

        let state = WalReader::replay_state_from_base(&path).unwrap();
        assert!(!state.salvaged_tail);
        assert_eq!(state.seen_idem_hashes.len(), 2);
        assert!(state.seen_idem_hashes.contains(&h1));
        assert!(state.seen_idem_hashes.contains(&h2));
        let ids: Vec<&str> = state.pending.iter().map(|r| r.msg_id.as_str()).collect();
        assert_eq!(ids, vec!["m2", "m3"]);

        cleanup_segments(&path);
    }

    #[tokio::test]
    async fn torn_tail_and_corrupt_header_salvage_and_heal_on_reopen() {
        let path = temp_wal_path("torn_tail");
        let writer = WalWriter::open(
            &path,
            WalConfig {
                sync_on_flush: false,
                ..Default::default()
            },
        )
        .unwrap();
        writer
            .enqueue_bytes(encode_pending("good-1", "+5511999990001", b"payload-good"))
            .unwrap();
        writer.flush().await.unwrap();
        drop(writer);

        // Append a malicious/corrupt trailing block with 0xFFFF_FFFF comp_len (would OOM without bounds check)
        {
            let mut f = OpenOptions::new().append(true).open(&path).unwrap();
            let mut bad_hdr = [0u8; BLOCK_HEADER_V2_SIZE];
            bad_hdr[0..4].copy_from_slice(&BLOCK_MAGIC_V2);
            bad_hdr[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
            bad_hdr[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
            bad_hdr[12..16].copy_from_slice(&1u32.to_le_bytes());
            f.write_all(&bad_hdr).unwrap();
            f.write_all(b"partial-junk").unwrap();
        }

        // Replay must salvage good-1 cleanly without panicking or losing earlier blocks
        let state = WalReader::replay_state_from_base(&path).unwrap();
        assert!(state.salvaged_tail);
        assert_eq!(state.pending.len(), 1);
        assert_eq!(state.pending[0].msg_id, "good-1");

        // Reopening must heal the tail and allow appending good-2 cleanly
        let writer2 = WalWriter::open(
            &path,
            WalConfig {
                sync_on_flush: false,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(writer2.stats().salvaged_tail_blocks, 1);
        writer2
            .enqueue_batch(vec![encode_pending("good-2", "+5511999990002", b"payload-2")])
            .unwrap();
        writer2.flush().await.unwrap();
        drop(writer2);

        let state2 = WalReader::replay_state_from_base(&path).unwrap();
        assert!(!state2.salvaged_tail);
        let ids: Vec<&str> = state2.pending.iter().map(|r| r.msg_id.as_str()).collect();
        assert_eq!(ids, vec!["good-1", "good-2"]);

        cleanup_segments(&path);
    }

    #[tokio::test]
    async fn sealed_segment_corruption_fails_closed() {
        let path = temp_wal_path("sealed_corrupt");
        let writer = WalWriter::open(
            &path,
            WalConfig {
                sync_on_flush: false,
                max_segment_bytes: 64,
                ..Default::default()
            },
        )
        .unwrap();
        writer
            .enqueue_bytes(encode_pending("m1", "+5511999990001", b"aaaaaaaaaaaa"))
            .unwrap();
        writer.flush().await.unwrap();
        writer
            .enqueue_bytes(encode_pending("m2", "+5511999990002", b"bbbbbbbbbbbb"))
            .unwrap();
        writer.flush().await.unwrap();
        drop(writer);

        let segs = list_indexed_segments(&path);
        assert!(segs.len() >= 2, "expected rotation into >=2 segments");

        // Flip a byte inside the compressed payload of the sealed segment 0
        {
            let mut data = std::fs::read(&segs[0].1).unwrap();
            let last = data.len() - 1;
            data[last] ^= 0xFF;
            std::fs::write(&segs[0].1, data).unwrap();
        }

        let err = WalReader::replay_state_from_base(&path).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        cleanup_segments(&path);
    }

    #[tokio::test]
    async fn restart_after_pruning_preserves_monotonic_segment_index_and_order() {
        let path = temp_wal_path("prune_monotonic");
        let cfg = WalConfig {
            sync_on_flush: false,
            max_segment_bytes: 64,
            ..Default::default()
        };
        let writer = WalWriter::open(&path, cfg.clone()).unwrap();
        for i in 0..4 {
            writer
                .enqueue_bytes(encode_pending(
                    &format!("m{i}"),
                    "+5511999990001",
                    b"0123456789abcdef0123456789abcdef",
                ))
                .unwrap();
            writer.flush().await.unwrap();
        }
        // Complete m0 and m1 (in earlier segments), leaving m3 active
        writer.enqueue_bytes(encode_completed("m0")).unwrap();
        writer.enqueue_bytes(encode_completed("m1")).unwrap();
        writer.flush().await.unwrap();

        let active_before = writer.active_segment_index();
        assert!(active_before >= 2);
        let pruned = writer
            .prune_sealed_segments(Duration::ZERO, Some(active_before))
            .unwrap();
        assert!(pruned >= 2);
        assert_eq!(writer.stats().segments_pruned, pruned as u64);
        drop(writer);

        // Even though segment 0 & 1 were deleted, has_any_segments() is true and reopen
        // must use >= active_before (never colliding with or going below existing indices).
        assert!(has_any_segments(&path));
        let writer2 = WalWriter::open(&path, cfg).unwrap();
        assert!(writer2.active_segment_index() >= active_before);
        writer2
            .enqueue_bytes(encode_pending("m-after", "+5511999990002", b"new"))
            .unwrap();
        writer2.flush().await.unwrap();
        drop(writer2);

        let state = WalReader::replay_state_from_base(&path).unwrap();
        assert!(state.pending.iter().any(|r| r.msg_id == "m-after"));

        cleanup_segments(&path);
    }
}
