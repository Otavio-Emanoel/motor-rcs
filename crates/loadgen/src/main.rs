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
}

fn build_payload_pool(count: usize, num_phones: usize) -> Vec<Bytes> {
    let phones = num_phones.max(1);
    (0..count)
        .map(|i| {
            let s = format!(
                r#"{{"msisdn":"+551199999{:04}","text":"Motor RCS Simulação 1M"}}"#,
                i % phones
            );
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
    let payloads = Arc::new(build_payload_pool(2048, args.num_phones));

    let total_tasks = args.connections * args.streams_per_conn;
    let pacing_interval = if args.target_tps > 0 {
        Some(Duration::from_nanos(
            (1_000_000_000u64 * total_tasks as u64) / args.target_tps.max(1),
        ))
    } else {
        None
    };

    println!(
        "Starting loadgen -> {} | conns={} streams/conn={} (total_in_flight={}) warmup={}s duration={}s target_tps={}",
        args.target, args.connections, args.streams_per_conn, total_tasks, args.warmup_secs, args.duration_secs, args.target_tps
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
                    let seq = seq_counter.fetch_add(1, Ordering::Relaxed);
                    if args.total_messages > 0 && seq >= args.total_messages {
                        stop.store(true, Ordering::Release);
                        break;
                    }
                    let payload = payloads[local_idx % payloads.len()].clone();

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

                    let req = Request::builder()
                        .method(Method::POST)
                        .uri("/v1/messages")
                        .header("content-type", "application/json")
                        .body(Full::new(payload))
                        .unwrap();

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
                                    ok_count += 1;
                                    let _ = hist.record(us);
                                } else {
                                    err_count += 1;
                                }
                            }
                        }
                        Err(_) => {
                            if is_rec {
                                err_count += 1;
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
        assert!(std::str::from_utf8(&pool[0]).unwrap().contains("\"msisdn\":\"+5511999990000\""));
    }
}
