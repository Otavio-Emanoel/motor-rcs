//! High-throughput HTTP/2 synthetic load generator with `hdrhistogram`
//! latency reporting (p50, p95, p99, p99.9) and sustained TPS metrics.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use clap::Parser;
use hdrhistogram::Histogram;
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http2::{self, SendRequest};
use hyper::header::HeaderValue;
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::net::TcpStream;

#[derive(Parser, Debug)]
#[command(name = "loadgen", about = "HTTP/2 Synthetic Load Generator")]
struct Args {
    #[arg(long, default_value = "127.0.0.1:8080")]
    target: SocketAddr,

    #[arg(long, default_value_t = 10)]
    duration_secs: u64,

    #[arg(long, default_value_t = 2)]
    warmup_secs: u64,

    #[arg(long, default_value_t = 16)]
    connections: usize,

    #[arg(long, default_value_t = 16)]
    streams_per_conn: usize,

    /// Optional target TPS across all workers (0 = saturated / max speed).
    #[arg(long, default_value_t = 0)]
    target_tps: u64,

    /// Optional exact number of messages to send (0 = use duration_secs).
    #[arg(long, default_value_t = 0)]
    total_messages: u64,

    /// Number of distinct MSISDN phone numbers in the payload pool.
    #[arg(long, default_value_t = 10000)]
    num_phones: usize,

    /// Messages per HTTP/2 request (1 = POST /v1/messages, >1 = NDJSON POST /v1/messages/batch).
    #[arg(long, default_value_t = 1)]
    batch_size: usize,

    /// Optional API key attached as x-api-key header on every request.
    #[arg(long)]
    api_key: Option<String>,

    /// Request priority header (normal|high); attaches x-priority: high when "high".
    #[arg(long, default_value = "normal")]
    priority: String,

    /// Send canonical rich card payloads instead of plain text.
    #[arg(long, default_value_t = false)]
    rich_card: bool,

    /// Optional callback webhook URL embedded inside each message payload.
    #[arg(long)]
    webhook_url: Option<String>,
}

fn escape_json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

fn format_message_json(
    msisdn: &str,
    text: &str,
    rich_card: bool,
    webhook_url: Option<&str>,
    seq: u64,
) -> String {
    let webhook_suffix = match webhook_url {
        Some(url) => format!(
            r#","webhook":{{"url":"{}","headers":{{"X-Trace":"loadgen"}}}}"#,
            escape_json_str(url)
        ),
        None => String::new(),
    };

    if rich_card {
        let dial_number = if seq % 2 == 0 {
            "08001234567"
        } else {
            "+5511999990000"
        };
        format!(
            r#"{{"msisdn":"{msisdn}","card":{{"title":"Motor RCS Oferta","description":"Conheca nossos planos digitais com atendimento rapido.","media":{{"url":"https://cdn.example.invalid/banner.jpg","mime_type":"image/jpeg","height":"MEDIUM"}},"orientation":"VERTICAL","suggestions":[{{"type":"dial","text":"Ligar agora","phone_number":"{dial_number}"}},{{"type":"url","text":"Saiba mais","url":"https://example.invalid/oferta","open_in":"webview"}},{{"type":"copy","text":"Copiar cupom","copy_text":"RCS2026"}}]}}{webhook_suffix}}}"#
        )
    } else {
        format!(r#"{{"msisdn":"{msisdn}","text":"{text}"{webhook_suffix}}}"#)
    }
}

#[cfg(test)]
fn build_payload_pool(count: usize, num_phones: usize) -> Vec<Bytes> {
    build_payload_pool_with_options(count, num_phones, false, None)
}

fn build_payload_pool_with_options(
    count: usize,
    num_phones: usize,
    rich_card: bool,
    webhook_url: Option<&str>,
) -> Vec<Bytes> {
    let phones = num_phones.max(1);
    (0..count)
        .map(|i| {
            let msisdn = format!("+551199999{:04}", i % phones);
            let s = format_message_json(
                &msisdn,
                "Motor RCS Simulação 1M",
                rich_card,
                webhook_url,
                i as u64,
            );
            Bytes::from(s)
        })
        .collect()
}

fn build_batch_pool_with_options(
    count: usize,
    num_phones: usize,
    batch_size: usize,
    rich_card: bool,
    webhook_url: Option<&str>,
) -> Vec<Bytes> {
    let phones = num_phones.max(1);
    let bs = batch_size.max(1);
    (0..count)
        .map(|b| {
            let cap = if rich_card { bs * 512 } else { bs * 96 };
            let mut s = String::with_capacity(cap);
            for j in 0..bs {
                let idx = (b * bs + j) % phones;
                let msisdn = format!("+551199999{:04}", idx);
                s.push_str(&format_message_json(
                    &msisdn,
                    "Motor RCS Simulação 1M",
                    rich_card,
                    webhook_url,
                    (b * bs + j) as u64,
                ));
                s.push('\n');
            }
            Bytes::from(s)
        })
        .collect()
}

async fn connect_h2(target: SocketAddr) -> anyhow::Result<SendRequest<Full<Bytes>>> {
    let stream = TcpStream::connect(target).await?;
    stream.set_nodelay(true)?;
    let (sender, conn) = http2::Builder::new(TokioExecutor::new())
        .initial_stream_window_size(1024 * 1024)
        .initial_connection_window_size(8 * 1024 * 1024)
        .handshake(TokioIo::new(stream))
        .await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    Ok(sender)
}

struct WorkerStats {
    hist: Histogram<u64>,
    ok_count: u64,
    err_count: u64,
}

#[tokio::main(flavor = "multi_thread")]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let batch_size = args.batch_size.max(1);
    let api_key = match args.api_key.as_deref() {
        Some(k) => Some(HeaderValue::from_str(k)?),
        None => None,
    };
    let is_high_priority = args.priority.eq_ignore_ascii_case("high");
    let rich_card = args.rich_card;
    let webhook_url = Arc::new(args.webhook_url.clone());
    let uri: &'static str = if batch_size > 1 {
        "/v1/messages/batch"
    } else {
        "/v1/messages"
    };
    let payloads = Arc::new(if batch_size > 1 {
        build_batch_pool_with_options(
            512,
            args.num_phones,
            batch_size,
            rich_card,
            webhook_url.as_deref(),
        )
    } else {
        build_payload_pool_with_options(2048, args.num_phones, rich_card, webhook_url.as_deref())
    });

    let total_tasks = args.connections * args.streams_per_conn;
    let pacing_interval = if args.target_tps > 0 {
        Some(Duration::from_nanos(
            (1_000_000_000u64 * total_tasks as u64) / args.target_tps.max(1),
        ))
    } else {
        None
    };

    println!(
        "Starting loadgen -> {} | uri={} batch={} conns={} streams/conn={} (total_in_flight={}) warmup={}s duration={}s target_tps={}",
        args.target, uri, batch_size, args.connections, args.streams_per_conn, total_tasks, args.warmup_secs, args.duration_secs, args.target_tps
    );

    let mut senders = Vec::with_capacity(args.connections);
    for _ in 0..args.connections {
        senders.push(connect_h2(args.target).await?);
    }

    let recording = Arc::new(AtomicBool::new(args.warmup_secs == 0));
    let stop = Arc::new(AtomicBool::new(false));
    let seq_counter = Arc::new(AtomicU64::new(0));

    let mut handles = Vec::with_capacity(total_tasks);
    for (conn_idx, sender) in senders.into_iter().enumerate() {
        for stream_idx in 0..args.streams_per_conn {
            let mut sender = sender.clone();
            let payloads = Arc::clone(&payloads);
            let recording = Arc::clone(&recording);
            let stop = Arc::clone(&stop);
            let seq_counter = Arc::clone(&seq_counter);
            let target = args.target;
            let api_key = api_key.clone();
            let webhook_url = Arc::clone(&webhook_url);

            handles.push(tokio::spawn(async move {
                let mut hist = Histogram::<u64>::new_with_bounds(1, 60_000_000, 3)
                    .expect("failed to create histogram");
                let mut ok_count = 0u64;
                let mut err_count = 0u64;
                let mut local_idx = conn_idx * 131 + stream_idx;

                while !stop.load(Ordering::Relaxed) {
                    if let Some(interval) = pacing_interval {
                        tokio::time::sleep(interval).await;
                    }

                    local_idx = local_idx.wrapping_add(1);
                    let seq = seq_counter.fetch_add(batch_size as u64, Ordering::Relaxed);
                    if args.total_messages > 0 && seq >= args.total_messages {
                        stop.store(true, Ordering::Release);
                        break;
                    }
                    let payload = if args.num_phones > 2048 {
                        if batch_size > 1 {
                            let cap = if rich_card {
                                batch_size * 512
                            } else {
                                batch_size * 96
                            };
                            let mut s = String::with_capacity(cap);
                            for j in 0..batch_size {
                                let cur_seq = seq + j as u64;
                                let p = cur_seq % args.num_phones as u64;
                                let msisdn = format!("+55119{:08}", p);
                                s.push_str(&format_message_json(
                                    &msisdn,
                                    "Motor RCS Conversacional",
                                    rich_card,
                                    webhook_url.as_deref(),
                                    cur_seq,
                                ));
                                s.push('\n');
                            }
                            Bytes::from(s)
                        } else {
                            let p = seq % args.num_phones as u64;
                            let msisdn = format!("+55119{:08}", p);
                            Bytes::from(format_message_json(
                                &msisdn,
                                "Motor RCS Conversacional",
                                rich_card,
                                webhook_url.as_deref(),
                                seq,
                            ))
                        }
                    } else {
                        payloads[local_idx % payloads.len()].clone()
                    };

                    if sender.ready().await.is_err() {
                        match connect_h2(target).await {
                            Ok(fresh) => sender = fresh,
                            Err(_) => {
                                if recording.load(Ordering::Relaxed) {
                                    err_count += 1;
                                }
                                tokio::time::sleep(Duration::from_millis(5)).await;
                                continue;
                            }
                        }
                        if sender.ready().await.is_err() {
                            if recording.load(Ordering::Relaxed) {
                                err_count += 1;
                            }
                            continue;
                        }
                    }

                    let mut req_builder = Request::builder()
                        .method(Method::POST)
                        .uri(uri)
                        .header(
                            "content-type",
                            if batch_size > 1 {
                                "application/x-ndjson"
                            } else {
                                "application/json"
                            },
                        );
                    if let Some(ref key) = api_key {
                        req_builder = req_builder.header("x-api-key", key.clone());
                    }
                    if is_high_priority {
                        req_builder = req_builder.header("x-priority", "high");
                    }
                    let req = req_builder.body(Full::new(payload)).unwrap();

                    let t0 = Instant::now();
                    let res = sender.send_request(req).await;
                    let is_rec = recording.load(Ordering::Relaxed);

                    match res {
                        Ok(resp) => {
                            let status = resp.status();
                            let mut body = resp.into_body();
                            while let Some(frame) = body.frame().await {
                                if frame.is_err() {
                                    break;
                                }
                            }
                            let us = t0.elapsed().as_micros().clamp(1, 60_000_000) as u64;
                            if is_rec {
                                if status == StatusCode::ACCEPTED {
                                    ok_count += batch_size as u64;
                                    let _ = hist.record(us);
                                } else {
                                    err_count += batch_size as u64;
                                }
                            }
                        }
                        Err(_) => {
                            if is_rec {
                                err_count += batch_size as u64;
                            }
                        }
                    }
                }

                WorkerStats {
                    hist,
                    ok_count,
                    err_count,
                }
            }));
        }
    }

    if args.warmup_secs > 0 {
        tokio::time::sleep(Duration::from_secs(args.warmup_secs)).await;
        recording.store(true, Ordering::Release);
    }

    let measure_start = Instant::now();
    if args.total_messages > 0 {
        while !stop.load(Ordering::Acquire) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    } else {
        tokio::time::sleep(Duration::from_secs(args.duration_secs)).await;
        stop.store(true, Ordering::Release);
    }
    let elapsed = measure_start.elapsed();

    let mut merged = Histogram::<u64>::new_with_bounds(1, 60_000_000, 3)?;
    let mut total_ok = 0u64;
    let mut total_err = 0u64;

    for h in handles {
        let ws = h.await?;
        merged.add(&ws.hist)?;
        total_ok += ws.ok_count;
        total_err += ws.err_count;
    }

    let tps = total_ok as f64 / elapsed.as_secs_f64();
    println!("\n=== Loadgen Results ===");
    println!("Elapsed:      {:.2?}", elapsed);
    println!("Accepted:     {} (errors: {})", total_ok, total_err);
    println!("Throughput:   {:.2} TPS", tps);
    println!("Latency p50:  {:.3} ms", merged.value_at_quantile(0.50) as f64 / 1000.0);
    println!("Latency p95:  {:.3} ms", merged.value_at_quantile(0.95) as f64 / 1000.0);
    println!("Latency p99:  {:.3} ms", merged.value_at_quantile(0.99) as f64 / 1000.0);
    println!("Latency p99.9:{:.3} ms", merged.value_at_quantile(0.999) as f64 / 1000.0);
    println!("Latency max:  {:.3} ms", merged.max() as f64 / 1000.0);

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_pool_builds_valid_json_with_msisdn() {
        let pool = build_payload_pool(8, 10);
        assert_eq!(pool.len(), 8);
        assert_eq!(
            std::str::from_utf8(&pool[0]).unwrap(),
            r#"{"msisdn":"+5511999990000","text":"Motor RCS Simulação 1M"}"#
        );
    }

    #[test]
    fn rich_card_payload_contains_card_and_suggestions() {
        let pool = build_payload_pool_with_options(
            2,
            10,
            true,
            Some("http://127.0.0.1:9090/callback"),
        );
        let p0 = std::str::from_utf8(&pool[0]).unwrap();
        let p1 = std::str::from_utf8(&pool[1]).unwrap();
        for p in [p0, p1] {
            assert!(p.contains("\"card\":{"), "missing card object: {p}");
            assert!(p.contains("\"media\":{"), "missing media object: {p}");
            assert!(p.contains("\"suggestions\":["), "missing suggestions: {p}");
            assert!(p.contains("\"type\":\"dial\""), "missing dial suggestion: {p}");
            assert!(p.contains("\"type\":\"url\""), "missing url suggestion: {p}");
            assert!(p.contains("\"open_in\":\"webview\""), "missing webview: {p}");
            assert!(p.contains("\"type\":\"copy\""), "missing copy suggestion: {p}");
            assert!(
                p.contains(r#""webhook":{"url":"http://127.0.0.1:9090/callback","headers":{"X-Trace":"loadgen"}}"#),
                "missing webhook field: {p}"
            );
            assert_eq!(p.matches('{').count(), p.matches('}').count(), "unbalanced braces: {p}");
            assert_eq!(p.matches('[').count(), p.matches(']').count(), "unbalanced brackets: {p}");
        }
        assert!(p0.contains("\"phone_number\":\"08001234567\""));
        assert!(p1.contains("\"phone_number\":\"+5511999990000\""));
    }
}
