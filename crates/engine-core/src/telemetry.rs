//! Asynchronous non-blocking ClickHouse telemetry pipeline.
//! Uses a bounded `try_send` channel so slow/unavailable ClickHouse never stalls the hot path.
//! A dedicated background thread maintains a persistent HTTP/1.1 keep-alive connection,
//! formats strictly escaped 10-column TabSeparated batches, logs ClickHouse error bodies,
//! backs off exponentially on outage, and flushes remaining events on shutdown.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Weak};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_BACKOFF: Duration = Duration::from_secs(30);

const INSERT_QUERY_ENCODED: &str = "INSERT%20INTO%20motor_rcs.message_events%20\
(message_id,campaign_id,client_id,msisdn_hash,channel,status,billing_type,button_label,latency_us,timestamp)\
%20FORMAT%20TabSeparated";

/// Lightweight 10-column telemetry event emitted on every FSM state transition and click.
#[derive(Debug, Clone)]
pub struct TelemetryEvent {
    pub message_id: String,
    pub campaign_id: Arc<str>,
    pub client_id: Arc<str>,
    pub msisdn_hash: u64,
    pub channel: &'static str,
    pub status: &'static str,
    pub billing_type: &'static str,
    pub button_label: String,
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

        let weak = Arc::downgrade(&collector);
        let _ = thread::Builder::new()
            .name("clickhouse-flusher".into())
            .spawn(move || {
                run_flusher_loop(
                    rx,
                    sanitize_header_value(&clickhouse_host_port),
                    sanitize_header_value(&user),
                    sanitize_header_value(&password),
                    weak,
                );
            })
            .expect("failed to spawn clickhouse-flusher thread");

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

/// Strips CR/LF/NUL characters to prevent HTTP header injection via config or credentials.
fn sanitize_header_value(raw: &str) -> String {
    raw.chars()
        .filter(|&c| c != '\r' && c != '\n' && c != '\0')
        .collect()
}

/// Escapes a string directly into `out` following ClickHouse `TabSeparated` rules
/// (`\\`, `\t`, `\n`, `\r`, `\0`) with zero intermediate allocations.
#[inline]
pub fn write_tsv_escaped(out: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    let mut last = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        let esc: Option<&[u8]> = match b {
            b'\\' => Some(br"\\"),
            b'\t' => Some(br"\t"),
            b'\n' => Some(br"\n"),
            b'\r' => Some(br"\r"),
            b'\0' => Some(br"\0"),
            _ => None,
        };
        if let Some(rep) = esc {
            if i > last {
                out.extend_from_slice(&bytes[last..i]);
            }
            out.extend_from_slice(rep);
            last = i + 1;
        }
    }
    if last < bytes.len() {
        out.extend_from_slice(&bytes[last..]);
    }
}

/// Formats a batch of [`TelemetryEvent`] rows into ClickHouse 10-column `TabSeparated` format.
pub fn format_tsv_batch(batch: &[TelemetryEvent], out: &mut Vec<u8>) {
    out.clear();
    for ev in batch {
        write_tsv_escaped(out, &ev.message_id);
        out.push(b'\t');
        write_tsv_escaped(out, &ev.campaign_id);
        out.push(b'\t');
        write_tsv_escaped(out, &ev.client_id);
        out.push(b'\t');
        let _ = write!(
            out,
            "{}\t{}\t{}\t{}\t",
            ev.msisdn_hash, ev.channel, ev.status, ev.billing_type
        );
        write_tsv_escaped(out, &ev.button_label);
        let secs = ev.timestamp_ms / 1000;
        let ms = ev.timestamp_ms % 1000;
        let _ = writeln!(out, "\t{}\t{}.{:03}", ev.latency_us, secs, ms);
    }
}

fn connect_clickhouse(host_port: &str) -> std::io::Result<TcpStream> {
    let mut last_err = None;
    let addrs: Vec<_> = host_port.to_socket_addrs()?.collect();
    if addrs.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("no addresses resolved for {host_port}"),
        ));
    }
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                stream.set_write_timeout(Some(IO_TIMEOUT))?;
                stream.set_read_timeout(Some(IO_TIMEOUT))?;
                return Ok(stream);
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| std::io::Error::other("ClickHouse connect failed")))
}

/// Sends a batch over a persistent keep-alive TCP connection, reconnecting once on stale socket.
fn post_clickhouse_tsv_keepalive(
    conn: &mut Option<TcpStream>,
    host_port: &str,
    user: &str,
    password: &str,
    body: &[u8],
) -> std::io::Result<()> {
    for attempt in 0..2 {
        let reused = conn.is_some();
        if conn.is_none() {
            *conn = Some(connect_clickhouse(host_port)?);
        }
        let stream = conn.as_mut().unwrap();
        match send_one_tsv_http1(stream, host_port, user, password, body) {
            Ok(keep_open) => {
                if !keep_open {
                    *conn = None;
                }
                return Ok(());
            }
            Err(err) => {
                *conn = None;
                if reused && attempt == 0 {
                    continue;
                }
                return Err(err);
            }
        }
    }
    Err(std::io::Error::other("ClickHouse TSV insert failed"))
}

fn send_one_tsv_http1(
    stream: &mut TcpStream,
    host_port: &str,
    user: &str,
    password: &str,
    body: &[u8],
) -> std::io::Result<bool> {
    let req_head = format!(
        "POST /?query={INSERT_QUERY_ENCODED} HTTP/1.1\r\n\
         Host: {host_port}\r\n\
         X-ClickHouse-User: {user}\r\n\
         X-ClickHouse-Key: {password}\r\n\
         Content-Type: text/tab-separated-values\r\n\
         Content-Length: {}\r\n\
         Connection: keep-alive\r\n\r\n",
        body.len()
    );
    stream.write_all(req_head.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()?;

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    let n = reader.read_line(&mut status_line)?;
    if n == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "ClickHouse closed connection before status line",
        ));
    }

    let is_200 = status_line.starts_with("HTTP/1.1 200") || status_line.starts_with("HTTP/1.0 200");
    let mut content_len: Option<usize> = None;
    let mut chunked = false;
    let mut peer_close = status_line.starts_with("HTTP/1.0");

    loop {
        let mut line = String::new();
        let read_n = reader.read_line(&mut line)?;
        if read_n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let k = k.trim();
            let v = v.trim();
            if k.eq_ignore_ascii_case("content-length") {
                content_len = v.parse::<usize>().ok();
            } else if k.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            } else if k.eq_ignore_ascii_case("connection") && v.eq_ignore_ascii_case("close") {
                peer_close = true;
            }
        }
    }

    // Drain response body so keep-alive framing remains clean (capture up to 512B on error).
    let mut err_snippet = Vec::new();
    let mut keep_open = !peer_close;
    if let Some(len) = content_len {
        let mut remaining = len;
        let mut buf = [0u8; 512];
        while remaining > 0 {
            let want = remaining.min(buf.len());
            reader.read_exact(&mut buf[..want])?;
            if !is_200 && err_snippet.len() < 512 {
                let take = (512 - err_snippet.len()).min(want);
                err_snippet.extend_from_slice(&buf[..take]);
            }
            remaining -= want;
        }
    } else if chunked {
        loop {
            let mut size_line = String::new();
            if reader.read_line(&mut size_line)? == 0 {
                keep_open = false;
                break;
            }
            let size_hex = size_line.split(';').next().unwrap_or("").trim();
            let Ok(chunk_len) = usize::from_str_radix(size_hex, 16) else {
                keep_open = false;
                break;
            };
            if chunk_len == 0 {
                // Consume trailing CRLF after final 0-chunk.
                let mut trailer = String::new();
                let _ = reader.read_line(&mut trailer);
                break;
            }
            let mut remaining = chunk_len;
            let mut buf = [0u8; 512];
            while remaining > 0 {
                let want = remaining.min(buf.len());
                reader.read_exact(&mut buf[..want])?;
                if !is_200 && err_snippet.len() < 512 {
                    let take = (512 - err_snippet.len()).min(want);
                    err_snippet.extend_from_slice(&buf[..take]);
                }
                remaining -= want;
            }
            let mut crlf = [0u8; 2];
            reader.read_exact(&mut crlf)?;
        }
    } else {
        // Unknown framing -> close socket after reading small snippet if non-200.
        keep_open = false;
        if !is_200 {
            let mut buf = [0u8; 512];
            if let Ok(r) = reader.read(&mut buf) {
                err_snippet.extend_from_slice(&buf[..r]);
            }
        }
    }

    if !is_200 {
        let msg = String::from_utf8_lossy(&err_snippet);
        return Err(std::io::Error::other(format!(
            "ClickHouse HTTP error: {} ({})",
            status_line.trim(),
            msg.trim()
        )));
    }

    Ok(keep_open)
}

fn run_flusher_loop(
    rx: mpsc::Receiver<TelemetryEvent>,
    host_port: String,
    user: String,
    password: String,
    weak: Weak<TelemetryCollector>,
) {
    const MAX_BATCH: usize = 10_000;
    const FLUSH_INTERVAL: Duration = Duration::from_secs(1);

    let mut batch = Vec::with_capacity(MAX_BATCH);
    let mut tsv_buf = Vec::with_capacity(1024 * 1024);
    let mut last_flush = Instant::now();
    let mut conn: Option<TcpStream> = None;
    let mut backoff = Duration::ZERO;
    let mut next_allowed_flush = Instant::now();

    loop {
        let timeout = FLUSH_INTERVAL.saturating_sub(last_flush.elapsed());
        let disconnected = match rx.recv_timeout(timeout) {
            Ok(ev) => {
                batch.push(ev);
                while batch.len() < MAX_BATCH {
                    match rx.try_recv() {
                        Ok(more) => batch.push(more),
                        Err(_) => break,
                    }
                }
                false
            }
            Err(mpsc::RecvTimeoutError::Timeout) => false,
            Err(mpsc::RecvTimeoutError::Disconnected) => true,
        };

        let should_flush = !batch.is_empty()
            && (disconnected
                || batch.len() >= MAX_BATCH
                || last_flush.elapsed() >= FLUSH_INTERVAL);

        if should_flush {
            let now = Instant::now();
            if !disconnected && now < next_allowed_flush {
                // ClickHouse in outage backoff: drop stale batch so memory stays bounded.
                if let Some(c) = weak.upgrade() {
                    c.dropped.fetch_add(batch.len() as u64, Ordering::Relaxed);
                }
                batch.clear();
                last_flush = now;
                continue;
            }

            format_tsv_batch(&batch, &mut tsv_buf);
            match post_clickhouse_tsv_keepalive(&mut conn, &host_port, &user, &password, &tsv_buf) {
                Ok(()) => {
                    backoff = Duration::ZERO;
                    next_allowed_flush = Instant::now();
                    if let Some(c) = weak.upgrade() {
                        c.flushed.fetch_add(batch.len() as u64, Ordering::Relaxed);
                    }
                }
                Err(err) => {
                    backoff = if backoff.is_zero() {
                        Duration::from_secs(1)
                    } else {
                        (backoff * 2).min(MAX_BACKOFF)
                    };
                    next_allowed_flush = Instant::now() + backoff;
                    if let Some(c) = weak.upgrade() {
                        c.flush_errors.fetch_add(1, Ordering::Relaxed);
                    }
                    tracing::warn!(
                        error = %err,
                        rows = batch.len(),
                        backoff_secs = backoff.as_secs(),
                        "ClickHouse bulk insert failed"
                    );
                }
            }
            batch.clear();
            last_flush = Instant::now();
        }

        if disconnected {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn formats_10_column_tsv_batch_and_escapes_special_chars() {
        let ev = TelemetryEvent {
            message_id: "msg-1\tbad".into(),
            campaign_id: Arc::from("camp-promo"),
            client_id: Arc::from("acme\\co"),
            msisdn_hash: 12345,
            channel: "RCS",
            status: "CLICK",
            billing_type: "single",
            button_label: "Buy\tNow\nFast\r!".into(),
            latency_us: 250,
            timestamp_ms: 1_700_000_000_123,
        };
        let mut buf = Vec::new();
        format_tsv_batch(&[ev], &mut buf);
        let s = String::from_utf8(buf).unwrap();
        let line = s.strip_suffix('\n').unwrap();
        let cols: Vec<&str> = line.split('\t').collect();
        assert_eq!(cols.len(), 10, "expected exactly 10 TSV columns, got: {line:?}");
        assert_eq!(cols[0], r"msg-1\tbad");
        assert_eq!(cols[1], "camp-promo");
        assert_eq!(cols[2], r"acme\\co");
        assert_eq!(cols[3], "12345");
        assert_eq!(cols[4], "RCS");
        assert_eq!(cols[5], "CLICK");
        assert_eq!(cols[6], "single");
        assert_eq!(cols[7], r"Buy\tNow\nFast\r!");
        assert_eq!(cols[8], "250");
        assert_eq!(cols[9], "1700000000.123");
    }

    #[test]
    fn keepalive_flushes_explicit_10_column_insert_and_reuses_socket() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut captured = Vec::new();
            let mut reader = BufReader::new(sock.try_clone().unwrap());
            for _ in 0..2 {
                let mut req_line = String::new();
                reader.read_line(&mut req_line).unwrap();
                let mut content_len = 0usize;
                loop {
                    let mut h = String::new();
                    reader.read_line(&mut h).unwrap();
                    if h == "\r\n" || h == "\n" || h.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = h.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
                let mut body = vec![0u8; content_len];
                reader.read_exact(&mut body).unwrap();
                captured.push((req_line, String::from_utf8(body).unwrap()));
                sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n")
                    .unwrap();
            }
            captured
        });

        let mut conn = None;
        let host = addr.to_string();
        post_clickhouse_tsv_keepalive(&mut conn, &host, "motor", "pw", b"row1\n").unwrap();
        assert!(conn.is_some(), "keep-alive socket should stay open");
        post_clickhouse_tsv_keepalive(&mut conn, &host, "motor", "pw", b"row2\n").unwrap();

        let captured = srv.join().unwrap();
        assert_eq!(captured.len(), 2);
        assert!(captured[0].0.contains("billing_type,button_label,latency_us,timestamp"));
        assert_eq!(captured[0].1, "row1\n");
        assert_eq!(captured[1].1, "row2\n");
    }

    #[test]
    fn noop_collector_never_blocks() {
        let c = TelemetryCollector::noop();
        c.emit(TelemetryEvent {
            message_id: "m".into(),
            campaign_id: Arc::from("c"),
            client_id: Arc::from("d"),
            msisdn_hash: 1,
            channel: "RCS",
            status: "QUEUED",
            billing_type: "single",
            button_label: String::new(),
            latency_us: 10,
            timestamp_ms: 1000,
        });
        assert_eq!(c.emitted.load(Ordering::Relaxed), 0);
    }
}
