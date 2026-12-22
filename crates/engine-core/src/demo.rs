//! Demo WebSocket event bus, RSS reader, RBM admin proxy, and ClickHouse history query.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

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

    /// Emits an event if `msg_id` is a demo message (`demo-...`) or a virtual phone MSISDN.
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
        let escaped_sms = sms_text
            .unwrap_or("")
            .replace('\\', "\\\\")
            .replace('"', "\\\"");
        let json = format!(
            r#"{{"type":"event","message_id":"{msg_id}","msisdn":"{msisdn}","channel":"{channel}","status":"{status}","sms_text":"{escaped_sms}","ts_ms":{ts_ms}}}"#
        );
        let _ = self.tx.send(json);
    }
}

/// Reads current process RSS in megabytes from `/proc/self/statm`.
pub fn read_rss_mb() -> f64 {
    if let Ok(content) = std::fs::read_to_string("/proc/self/statm") {
        if let Some(pages_str) = content.split_whitespace().nth(1) {
            if let Ok(pages) = pages_str.parse::<u64>() {
                return (pages as f64 * 4096.0) / (1024.0 * 1024.0);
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
    let body = format!(r#"{{"msisdn":"{msisdn}","capability":"{capability}"}}"#);
    http1_request(rbm_addr, "POST", "/admin/numbers", &[], body.as_bytes())
}

/// Queries consolidated ClickHouse Materialized Views (`campaign_minute_counts` and `campaign_minute_stats`).
pub fn query_clickhouse_history(
    ch_host_port: &str,
    user: &str,
    password: &str,
) -> String {
    let addr: SocketAddr = match resolve_addr(ch_host_port) {
        Some(a) => a,
        None => return r#"{"error":"clickhouse_unconfigured","counts":[],"stats":[]}"#.to_string(),
    };

    let q_counts = "SELECT channel, status, sum(event_count) AS total FROM motor_rcs.campaign_minute_counts GROUP BY channel, status ORDER BY total DESC FORMAT JSON";
    let q_stats = "SELECT channel, uniqMerge(unique_msisdns) AS unique_recipients, quantilesTDigestWeightedMerge(0.5, 0.95, 0.99, 0.999)(latency_tdigest) AS percentiles_us FROM motor_rcs.campaign_minute_stats GROUP BY channel FORMAT JSON";

    let auth_headers = [
        ("X-ClickHouse-User", user),
        ("X-ClickHouse-Key", password),
    ];

    let counts_raw = http1_request(
        addr,
        "POST",
        "/",
        &auth_headers,
        q_counts.as_bytes(),
    )
    .unwrap_or_else(|_| r#"{"data":[]}"#.to_string());
    let stats_raw = http1_request(
        addr,
        "POST",
        "/",
        &auth_headers,
        q_stats.as_bytes(),
    )
    .unwrap_or_else(|_| r#"{"data":[]}"#.to_string());

    let counts_data = extract_json_array(&counts_raw, "\"data\":").unwrap_or("[]");
    let stats_data = extract_json_array(&stats_raw, "\"data\":").unwrap_or("[]");

    format!(r#"{{"counts":{counts_data},"stats":{stats_data}}}"#)
}

fn resolve_addr(host_port: &str) -> Option<SocketAddr> {
    use std::net::ToSocketAddrs;
    host_port.to_socket_addrs().ok()?.next()
}

fn extract_json_array<'a>(raw: &'a str, key: &str) -> Option<&'a str> {
    let idx = raw.find(key)? + key.len();
    let rest = raw[idx..].trim_start();
    if !rest.starts_with('[') {
        return None;
    }
    let mut depth = 0usize;
    for (i, ch) in rest.char_indices() {
        match ch {
            '[' => depth += 1,
            ']' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&rest[..=i]);
                }
            }
            _ => {}
        }
    }
    None
}

fn http1_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> std::io::Result<String> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;

    let mut req = format!(
        "{method} {path} HTTP/1.0\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");

    stream.write_all(req.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()?;

    let mut resp = String::new();
    stream.read_to_string(&mut resp)?;
    if let Some((_, resp_body)) = resp.split_once("\r\n\r\n") {
        Ok(resp_body.to_string())
    } else {
        Ok(resp)
    }
}
