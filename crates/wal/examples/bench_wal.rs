//! Simple sequential write throughput benchmark for `wal`.
//! Run with: `cargo run --release -p wal --example bench_wal`

use std::time::{Duration, Instant};
use wal::{WalConfig, WalWriter};

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let path = std::env::temp_dir().join("motor_rcs_wal_bench.wal");
    let _ = std::fs::remove_file(&path);

    let total_records: usize = 100_000;
    let payload = br#"{"msisdn":"+5511999990001","text":"Promocao relampago RCS motor-rcs","campaign":"bench-01"}"#;

    let writer = WalWriter::open(
        &path,
        WalConfig {
            block_size: 64 * 1024,
            max_batch_records: 500,
            flush_interval: Duration::from_millis(5),
            sync_on_flush: true,
            ..Default::default()
        },
    )
    .expect("failed to open WAL");

    let start = Instant::now();
    let mut last_seq = 0;
    for _ in 0..total_records {
        last_seq = writer.enqueue(payload).expect("enqueue failed");
    }
    writer.wait_committed(last_seq).await.expect("commit failed");
    let elapsed = start.elapsed();

    let stats = writer.stats();
    let rps = total_records as f64 / elapsed.as_secs_f64();
    let raw_mb_s = (stats.raw_bytes_written as f64 / (1024.0 * 1024.0)) / elapsed.as_secs_f64();
    let ratio = stats.raw_bytes_written as f64 / stats.compressed_bytes_written.max(1) as f64;

    println!("WAL Sequential Benchmark ({total_records} records):");
    println!("  Elapsed:          {:.2?}", elapsed);
    println!("  Throughput:       {:.0} records/s ({:.2} MB/s raw)", rps, raw_mb_s);
    println!("  Blocks written:   {} (fsyncs: {})", stats.blocks_written, stats.fsync_count);
    println!("  Compression:      {:.2}x ({} B -> {} B)", ratio, stats.raw_bytes_written, stats.compressed_bytes_written);

    drop(writer);
    let _ = std::fs::remove_file(&path);
}
