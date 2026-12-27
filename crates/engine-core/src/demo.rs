//! Demo WebSocket event bus, dynamic-page-size RSS reader, RBM admin proxy,
//! and bounded ClickHouse MV history query.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::json;
use tokio::sync::broadcast;

/// Broadcasts real-time JSON events for the Web UI virtual phones.
#[derive(Clone, Debug)]
pub struct DemoEventBus {
    tx: broadcast::Sender<String>,
}

impl Default for DemoEventBus {
    fn default() -> Self {
        Self::new()
    }
}

impl DemoEventBus {
    pub fn new() -> Self {
        let (tx, _) = broadcast::channel(1024);
        Self { tx }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<String> {
        self.tx.subscribe()
    }

    /// Returns `true` when at least one WebSocket subscriber is attached.
    #[inline]
    pub fn has_subscribers(&self) -> bool {
        self.tx.receiver_count() > 0
    }

    /// Emits a strictly serialized JSON event if `msg_id` is a demo message (`demo-...`)
    /// or targets one of the virtual demo phone MSISDNs.
    #[inline]
    pub fn emit_if_demo(
        &self,
        msg_id: &str,
        msisdn: &str,
        channel: &str,
        status: &str,
        sms_text: Option<&str>,
    ) {
        if !msg_id.starts_with("demo-")
            && msisdn != "+5511999990001"
            && msisdn != "+5511999990002"
        {
            return;
        }
        if self.tx.receiver_count() == 0 {
            return;
        }
        let ts_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let payload = json!({
            "type": "event",
            "message_id": msg_id,
            "msisdn": msisdn,
            "channel": channel,
            "status": status,
            "sms_text": sms_text.unwrap_or(""),
            "ts_ms": ts_ms,
        });
        let _ = self.tx.send(payload.to_string());
    }
}

fn os_page_size_bytes() -> f64 {
    static PAGE_SIZE: OnceLock<f64> = OnceLock::new();
    *PAGE_SIZE.get_or_init(|| {
        #[cfg(unix)]
        {
            let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
            if ps > 0 {
                return ps as f64;
            }
        }
        4096.0
    })
}

/// Reads current process RSS in megabytes from `/proc/self/statm` using the actual OS page size.
pub fn read_rss_mb() -> f64 {
    if let Ok(content) = std::fs::read_to_string("/proc/self/statm") {
        if let Some(pages_str) = content.split_whitespace().nth(1) {
            if let Ok(pages) = pages_str.parse::<u64>() {
                return (pages as f64 * os_page_size_bytes()) / (1024.0 * 1024.0);
            }
        }
    }
    0.0
}

/// Proxies a capability update (`RcsActive` / `OfflineTimeout` / `NoRcs`) to `rbm-mock`.
pub fn set_rbm_number_capability(
    rbm_addr: SocketAddr,
    msisdn: &str,
    capability: &str,
) -> std::io::Result<String> {
    let body = json!({
        "msisdn": msisdn,
        "capability": capability,
    })
    .to_string();
    http1_request(
        rbm_addr,
        "POST",
        "/admin/numbers",
        "application/json",
        &[],
        body.as_bytes(),
    )
}

/// Queries bounded 24-hour consolidated ClickHouse Materialized Views
/// (`campaign_minute_counts` and `campaign_minute_stats`).
pub fn query_clickhouse_history(ch_host_port: &str, user: &str, password: &str) -> String {
    let addr: SocketAddr = match resolve_addr(ch_host_port) {
        Some(a) => a,
        None => {
            return json!({
                "error": "clickhouse_unconfigured",
                "counts": [],
                "stats": [],
            })
            .to_string();
        }
    };

    let q_counts = "SELECT channel, status, sum(event_count) AS total \
                    FROM motor_rcs.campaign_minute_counts \
                    WHERE minute >= now() - INTERVAL 24 HOUR \
                    GROUP BY channel, status \
                    ORDER BY total DESC \
                    LIMIT 100 FORMAT JSON";
    let q_stats = "SELECT channel, \
                          uniqMerge(unique_msisdns) AS unique_recipients, \
                          quantilesTDigestWeightedMerge(0.5, 0.95, 0.99, 0.999)(latency_tdigest) AS percentiles_us \
                   FROM motor_rcs.campaign_minute_stats \
                   WHERE minute >= now() - INTERVAL 24 HOUR \
                   GROUP BY channel \
                   LIMIT 100 FORMAT JSON";

    let clean_user = strip_crlf(user);
    let clean_pass = strip_crlf(password);
    let auth_headers = [
        ("X-ClickHouse-User", clean_user.as_str()),
        ("X-ClickHouse-Key", clean_pass.as_str()),
    ];

    let counts = http1_request(
        addr,
        "POST",
        "/",
        "text/plain; charset=utf-8",
        &auth_headers,
        q_counts.as_bytes(),
    )
    .ok()
    .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
    .and_then(|v| v.get("data").cloned())
    .unwrap_or_else(|| json!([]));

    let stats = http1_request(
        addr,
        "POST",
        "/",
        "text/plain; charset=utf-8",
        &auth_headers,
        q_stats.as_bytes(),
    )
    .ok()
    .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
    .and_then(|v| v.get("data").cloned())
    .unwrap_or_else(|| json!([]));

    json!({
        "counts": counts,
        "stats": stats,
    })
    .to_string()
}

fn strip_crlf(s: &str) -> String {
    s.chars()
        .filter(|&c| c != '\r' && c != '\n' && c != '\0')
        .collect()
}

fn resolve_addr(host_port: &str) -> Option<SocketAddr> {
    use std::net::ToSocketAddrs;
    host_port.to_socket_addrs().ok()?.next()
}

fn http1_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    content_type: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> std::io::Result<String> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;

    let mut req = format!(
        "{method} {path} HTTP/1.0\r\nHost: {addr}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");

    stream.write_all(req.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()?;

    // Cap response read to 512 KiB to protect memory against misbehaving upstreams.
    let mut resp_bytes = Vec::with_capacity(4096);
    stream.take(512 * 1024).read_to_end(&mut resp_bytes)?;
    let resp = String::from_utf8_lossy(&resp_bytes);

    let (head, resp_body) = resp.split_once("\r\n\r\n").ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "malformed HTTP response (missing header terminator)",
        )
    })?;
    let status_line = head.lines().next().unwrap_or("");
    let ok_status = status_line.starts_with("HTTP/1.1 200")
        || status_line.starts_with("HTTP/1.0 200")
        || status_line.starts_with("HTTP/1.1 202");
    if !ok_status {
        return Err(std::io::Error::other(format!(
            "upstream HTTP error: {status_line}"
        )));
    }
    Ok(resp_body.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demo_bus_serializes_valid_json_with_control_chars_and_rss_reads_positive() {
        let bus = DemoEventBus::new();
        let mut rx = bus.subscribe();
        bus.emit_if_demo(
            "demo-1",
            "+5511999990001",
            "SMS",
            "FALLBACK_SMS",
            Some("Line 1\n\"quoted\"\t\\slash"),
        );
        let msg = rx.try_recv().unwrap();
        let v: serde_json::Value = serde_json::from_str(&msg).expect("valid JSON");
        assert_eq!(v["message_id"], "demo-1");
        assert_eq!(v["sms_text"], "Line 1\n\"quoted\"\t\\slash");
        assert!(os_page_size_bytes() >= 4096.0);
        assert!(read_rss_mb() >= 0.0);
    }
}
