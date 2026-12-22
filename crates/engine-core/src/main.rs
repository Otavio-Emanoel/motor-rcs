use std::net::{SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use engine_core::demo::DemoEventBus;
use engine_core::oltp::OltpCache;
use engine_core::telemetry::TelemetryCollector;
use engine_core::worker::{spawn_workers, EngineMetrics, WorkerConfig};
use engine_core::{bind_listener, serve, EngineState};
use tracing_subscriber::EnvFilter;
use wal::WalConfig;

#[derive(Parser, Debug)]
#[command(name = "engine-core", about = "Shared-Nothing RCS/SMS Messaging Engine")]
struct Args {
    #[arg(long, default_value = "127.0.0.1:8080")]
    bind: SocketAddr,

    #[arg(long, default_value = "127.0.0.1:8081")]
    rbm_addr: String,

    #[arg(long)]
    smpp_addr: Option<String>,

    #[arg(long, default_value = "./wal-data")]
    wal_dir: PathBuf,

    /// Number of pinned worker threads (defaults to available CPU cores, capped at 4).
    #[arg(long)]
    workers: Option<usize>,

    #[arg(long, default_value_t = 32768)]
    ring_capacity: usize,

    #[arg(long, default_value_t = 8)]
    rbm_pool_size: usize,

    #[arg(long, default_value_t = 30000)]
    rcs_timeout_ms: u64,

    #[arg(long, default_value = "motor-rcs-rbm-secret")]
    hmac_secret: String,

    #[arg(long, default_value_t = true)]
    wal_sync: bool,

    #[arg(long)]
    database_url: Option<String>,

    #[arg(long)]
    clickhouse_addr: Option<String>,

    #[arg(long, default_value = "motor")]
    clickhouse_user: String,

    #[arg(long, default_value = "motor_password")]
    clickhouse_password: String,
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let args = Args::parse();
    let detected_cores = core_affinity::get_core_ids()
        .map(|c| c.len())
        .unwrap_or(2)
        .clamp(1, 4);
    let num_workers = args.workers.unwrap_or(detected_cores).max(1);

    let telemetry = if let Some(ref ch_addr) = args.clickhouse_addr {
        tracing::info!(clickhouse = %ch_addr, "starting async ClickHouse bulk telemetry flusher");
        TelemetryCollector::start(
            ch_addr.clone(),
            args.clickhouse_user.clone(),
            args.clickhouse_password.clone(),
        )
    } else {
        TelemetryCollector::noop()
    };

    let rbm_addr: SocketAddr = args
        .rbm_addr
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| anyhow::anyhow!("failed to resolve rbm_addr: {}", args.rbm_addr))?;
    let smpp_addr: Option<SocketAddr> = match args.smpp_addr {
        Some(ref s) => Some(
            s.to_socket_addrs()?
                .next()
                .ok_or_else(|| anyhow::anyhow!("failed to resolve smpp_addr: {s}"))?,
        ),
        None => None,
    };

    let demo_bus = DemoEventBus::new();

    let metrics = Arc::new(EngineMetrics::default());
    let workers = spawn_workers(
        num_workers,
        &WorkerConfig {
            ring_capacity: args.ring_capacity,
            wal_dir: args.wal_dir.clone(),
            wal_config: WalConfig {
                block_size: 256 * 1024,
                max_batch_records: 4000,
                flush_interval: Duration::from_millis(5),
                sync_on_flush: args.wal_sync,
            },
            rbm_addr,
            rbm_pool_size: args.rbm_pool_size,
            smpp_addr,
            rcs_timeout: Duration::from_millis(args.rcs_timeout_ms),
            telemetry: Some(telemetry),
            demo_bus: Some(demo_bus.clone()),
        },
        Arc::clone(&metrics),
    )?;

    let (listener, local) = bind_listener(args.bind).await?;
    tracing::info!(
        addr = %local,
        rbm_addr = %args.rbm_addr,
        smpp_addr = ?args.smpp_addr,
        workers = num_workers,
        wal_dir = %args.wal_dir.display(),
        "engine-core HTTP/2 server listening"
    );

    let oltp = if let Some(ref db_url) = args.database_url {
        let (cache, pool) = OltpCache::connect_and_load(db_url).await?;
        tracing::info!(
            clients = cache.clients.len(),
            api_keys = cache.api_keys.len(),
            campaigns = cache.campaigns.len(),
            "loaded OLTP cache from PostgreSQL 16"
        );
        OltpCache::spawn_refresh_loop(Arc::clone(&cache), pool, Duration::from_secs(10));
        cache
    } else {
        OltpCache::with_defaults()
    };

    let state = Arc::new(EngineState::with_config(
        workers,
        metrics,
        args.hmac_secret,
        oltp,
        demo_bus,
        rbm_addr,
        args.clickhouse_addr,
        args.clickhouse_user,
        args.clickhouse_password,
    ));
    serve(listener, state).await
}
