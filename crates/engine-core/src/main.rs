use std::net::{SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use mimalloc::MiMalloc;

#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;
use engine_core::billing::BillingTracker;
use engine_core::callback_dispatcher::ClientCallbackDispatcher;
use engine_core::capability_cache::{NegativeCapabilityCache, DEFAULT_NEG_CAP_MAX_ENTRIES};
use engine_core::credit_lease::{CreditLeaseManager, InMemoryCreditRefiller, PostgresCreditRefiller};
use engine_core::demo::DemoEventBus;
use engine_core::fallback::MultichannelFallbackDispatcher;
use engine_core::idempotency::RotatingIdempotencyFilter;
use engine_core::oauth::OAuthTokenManager;
use engine_core::oidc::{OidcConfig, OidcVerifier};
use engine_core::oltp::OltpCache;
use engine_core::phone::OptOutRegistry;
use engine_core::rbm_pool::RbmEndpoint;
use engine_core::telemetry::TelemetryCollector;
use engine_core::worker::{spawn_workers, EngineMetrics, WorkerConfig};
use engine_core::{bind_listener, serve_until_asymmetric, EngineState};
use tokio::sync::watch;
use tracing_subscriber::EnvFilter;
use wal::WalConfig;

#[derive(Parser, Debug)]
#[command(name = "engine-core", about = "Shared-Nothing RCS/SMS Messaging Engine")]
struct Args {
    /// Built-in HTTP healthcheck probe mode (exits 0 on HTTP 200, non-zero otherwise; removes curl from container).
    #[arg(long)]
    healthcheck: Option<String>,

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

    #[arg(long, default_value_t = 8192)]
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

    #[arg(long, default_value_t = false)]
    require_auth: bool,

    #[arg(long, default_value_t = 16_384)]
    max_inflight: u64,

    #[arg(long, default_value_t = false)]
    wal_replay: bool,

    #[arg(long)]
    fallback_whatsapp_url: Option<String>,

    #[arg(long)]
    fallback_email_url: Option<String>,

    #[arg(long, default_value_t = 8)]
    callback_workers: usize,

    #[arg(long, default_value_t = false)]
    enforce_credit_lease: bool,

    #[arg(long, default_value_t = 500)]
    credit_lease_block: i64,

    #[arg(long, default_value_t = 16_384)]
    max_inflight_per_tenant: u64,

    #[arg(long, default_value_t = false)]
    allow_private_webhooks: bool,

    #[arg(long)]
    callback_signing_secret: Option<String>,

    #[arg(long)]
    pubsub_oidc_audience: Option<String>,

    #[arg(long)]
    pubsub_oidc_service_account: Option<String>,

    #[arg(long)]
    pubsub_jwks_json: Option<String>,

    #[arg(long)]
    pubsub_jwks_url: Option<String>,

    #[arg(long, default_value_t = false)]
    oauth_required: bool,

    #[arg(long, default_value_t = false)]
    enable_demo_endpoints: bool,

    #[arg(long, default_value_t = 2048)]
    max_connections: usize,

    #[arg(long)]
    cors_origin: Option<String>,

    #[arg(long, default_value_t = 0)]
    wal_prealloc_mb: u64,

    #[arg(long, default_value_t = 0)]
    wal_max_segment_mb: u64,

    #[arg(long, default_value_t = 10)]
    shutdown_drain_secs: u64,

    #[arg(long, default_value_t = 86_400)]
    neg_cap_ttl_secs: u64,
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

fn run_http_healthcheck(url: &str) -> anyhow::Result<()> {
    use std::io::{Read, Write};
    let rest = url
        .trim()
        .strip_prefix("http://")
        .ok_or_else(|| anyhow::anyhow!("healthcheck URL must start with http://"))?;
    let (host_port, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let addr = host_port
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| anyhow::anyhow!("failed to resolve {host_port}"))?;
    let mut stream = std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\n\r\n"
    )?;
    stream.flush()?;
    let mut buf = [0u8; 64];
    let n = stream.read(&mut buf)?;
    let head = std::str::from_utf8(&buf[..n]).unwrap_or("");
    if head.starts_with("HTTP/1.1 200") || head.starts_with("HTTP/1.0 200") {
        Ok(())
    } else {
        anyhow::bail!("unhealthy response: {}", head.lines().next().unwrap_or("eof"))
    }
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    if let Some(ref url) = args.healthcheck {
        return run_http_healthcheck(url);
    }
    let detected_cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2);
    // Avoid oversubscribing <= 2 vCPU hosts: 1 edge thread + N workers + WAL threads.
    let edge_threads = if detected_cores <= 2 { 1 } else { 2 };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(edge_threads)
        .thread_name("engine-edge")
        .enable_all()
        .build()?;
    rt.block_on(async_main(args, detected_cores, edge_threads))
}

async fn async_main(args: Args, detected_cores: usize, edge_threads: usize) -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    if args.rcs_timeout_ms <= 5 || args.ring_capacity < 64 || args.max_inflight == 0 {
        anyhow::bail!(
            "invalid configuration: require rcs_timeout_ms > 5 (got {}), ring_capacity >= 64 (got {}), max_inflight > 0 (got {})",
            args.rcs_timeout_ms,
            args.ring_capacity,
            args.max_inflight
        );
    }
    let default_workers = detected_cores.clamp(1, 4);
    let num_workers = args.workers.unwrap_or(default_workers).max(1);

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

    let rbm_endpoint = RbmEndpoint::parse(&args.rbm_addr)?;
    let rbm_addr: SocketAddr = format!("{}:{}", rbm_endpoint.host, rbm_endpoint.port)
        .to_socket_addrs()
        .ok()
        .and_then(|mut it| it.next())
        .unwrap_or_else(|| "127.0.0.1:8081".parse().unwrap());
    let smpp_addr: Option<SocketAddr> = match args.smpp_addr {
        Some(ref s) => Some(
            s.to_socket_addrs()?
                .next()
                .ok_or_else(|| anyhow::anyhow!("failed to resolve smpp_addr: {s}"))?,
        ),
        None => None,
    };

    let demo_bus = DemoEventBus::new();
    let optouts = Arc::new(OptOutRegistry::new());
    let billing = Arc::new(BillingTracker::new());
    let idempotency = Arc::new(RotatingIdempotencyFilter::new(
        500_000,
        0.001,
        Duration::from_secs(300),
    ));
    let capability_cache = Arc::new(NegativeCapabilityCache::new(
        args.neg_cap_ttl_secs.saturating_mul(1000),
        DEFAULT_NEG_CAP_MAX_ENTRIES,
    ));
    let callback_dispatcher = ClientCallbackDispatcher::start_with_config(
        args.callback_workers,
        args.callback_signing_secret.clone().map(String::into_bytes),
        args.allow_private_webhooks,
    );
    let fallback_dispatcher = MultichannelFallbackDispatcher::new_with_policy(
        args.fallback_whatsapp_url.clone(),
        args.fallback_email_url.clone(),
        args.allow_private_webhooks,
    );
    if args.hmac_secret == "motor-rcs-rbm-secret" {
        tracing::warn!("using default development --hmac-secret; set a strong secret in production");
    }
    let oauth = Arc::new(OAuthTokenManager::from_env());
    if args.oauth_required && !oauth.has_credentials_configured() {
        anyhow::bail!(
            "invalid configuration: --oauth-required set but no RBM_ACCESS_TOKEN, RBM_CREDENTIALS_FILE, or RBM_CREDENTIALS_JSON configured"
        );
    }
    let oidc_verifier = if let Some(ref aud) = args.pubsub_oidc_audience {
        let cfg = match args.pubsub_oidc_service_account {
            Some(ref email) => OidcConfig::for_google_service_account(aud.clone(), email.clone()),
            None => {
                tracing::warn!(
                    audience = %aud,
                    "pubsub_oidc_audience set without --pubsub-oidc-service-account email pinning"
                );
                OidcConfig::for_google(aud.clone())
            }
        };
        let verifier = Arc::new(OidcVerifier::new(cfg));
        if let Some(ref jwks) = args.pubsub_jwks_json {
            let loaded = verifier.load_jwks_json(jwks)?;
            if loaded == 0 {
                anyhow::bail!("pubsub_jwks_json loaded 0 valid >=2048-bit RS256 keys");
            }
            tracing::info!(audience = %aud, keys = loaded, "loaded Cloud Pub/Sub OIDC JWKS");
            if let Some(ref url) = args.pubsub_jwks_url {
                OidcVerifier::spawn_jwks_refresh_loop(
                    Arc::clone(&verifier),
                    url.clone(),
                    Duration::from_secs(3600),
                );
            }
        } else if let Some(ref url) = args.pubsub_jwks_url {
            let loaded = verifier.refresh_from_url(url).await?;
            tracing::info!(audience = %aud, url = %url, keys = loaded, "fetched Cloud Pub/Sub OIDC JWKS over HTTPS");
            OidcVerifier::spawn_jwks_refresh_loop(
                Arc::clone(&verifier),
                url.clone(),
                Duration::from_secs(3600),
            );
        } else {
            anyhow::bail!(
                "invalid configuration: --pubsub-oidc-audience requires --pubsub-jwks-json or --pubsub-jwks-url"
            );
        }
        Some(verifier)
    } else {
        None
    };

    let (server_ready_tx, server_ready_rx) = watch::channel(false);
    let wal_replay_remaining = Arc::new(AtomicU64::new(num_workers as u64));
    let smpp_required = smpp_addr.is_some();
    let smpp_connected_mask = Arc::new(AtomicU64::new(if smpp_required { 0 } else { u64::MAX }));
    let tenant_inflight = Arc::new(dashmap::DashMap::new());
    let wal_max_segment_bytes = if args.wal_max_segment_mb > 0 {
        args.wal_max_segment_mb.saturating_mul(1024 * 1024)
    } else if args.wal_replay {
        64 * 1024 * 1024
    } else {
        0
    };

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
                preallocate_bytes: args.wal_prealloc_mb.saturating_mul(1024 * 1024),
                max_segment_bytes: wal_max_segment_bytes,
            },
            rbm_addr,
            rbm_endpoint: Some(rbm_endpoint.clone()),
            rbm_pool_size: args.rbm_pool_size,
            oauth: Some(Arc::clone(&oauth)),
            smpp_addr,
            rcs_timeout: Duration::from_millis(args.rcs_timeout_ms),
            telemetry: Some(Arc::clone(&telemetry)),
            demo_bus: Some(demo_bus.clone()),
            optouts: Some(Arc::clone(&optouts)),
            callback_dispatcher: Some(Arc::clone(&callback_dispatcher)),
            fallback_dispatcher: Some(Arc::clone(&fallback_dispatcher)),
            billing: Some(Arc::clone(&billing)),
            wal_replay: args.wal_replay,
            capability_cache: Some(Arc::clone(&capability_cache)),
            idempotency: Some(Arc::clone(&idempotency)),
            server_ready: Some(server_ready_rx),
            wal_replay_remaining: Some(Arc::clone(&wal_replay_remaining)),
            smpp_connected_mask: Some(Arc::clone(&smpp_connected_mask)),
            tenant_inflight: Some(Arc::clone(&tenant_inflight)),
        },
        Arc::clone(&metrics),
    )?;

    let (listener, local) = bind_listener(args.bind).await?;
    let (oltp, credit_leases) = if let Some(ref db_url) = args.database_url {
        let (cache, pool) = OltpCache::connect_and_load(db_url).await?;
        tracing::info!(
            clients = cache.clients.len(),
            api_keys = cache.api_keys.len(),
            campaigns = cache.campaigns.len(),
            "loaded OLTP cache from PostgreSQL 16"
        );
        let leases = args.enforce_credit_lease.then(|| {
            CreditLeaseManager::new(PostgresCreditRefiller::new(pool.clone()), args.credit_lease_block)
        });
        OltpCache::spawn_refresh_loop(Arc::clone(&cache), pool, Duration::from_secs(10));
        (cache, leases)
    } else {
        let cache = OltpCache::with_defaults();
        let leases = args.enforce_credit_lease.then(|| {
            let store = InMemoryCreditRefiller::new();
            for entry in cache.balances.iter() {
                store.set_balance(entry.key(), *entry.value());
            }
            CreditLeaseManager::new(store, args.credit_lease_block)
        });
        (cache, leases)
    };

    // Level-triggered release of replayed WAL dispatches after both listener bind and OLTP load succeed.
    let _ = server_ready_tx.send(true);
    tracing::info!(
        addr = %local,
        rbm_addr = %args.rbm_addr,
        smpp_addr = ?args.smpp_addr,
        workers = num_workers,
        wal_dir = %args.wal_dir.display(),
        require_auth = args.require_auth,
        wal_replay = args.wal_replay,
        max_inflight = args.max_inflight,
        max_inflight_per_tenant = args.max_inflight_per_tenant,
        allow_private_webhooks = args.allow_private_webhooks,
        enforce_credit_lease = args.enforce_credit_lease,
        shutdown_drain_secs = args.shutdown_drain_secs,
        oauth_configured = oauth.has_credentials_configured(),
        "engine-core HTTP/2 server listening"
    );

    let mut state = EngineState::with_config(
        workers,
        metrics,
        args.hmac_secret,
        oltp,
        demo_bus,
        rbm_addr,
        args.clickhouse_addr,
        args.clickhouse_user,
        args.clickhouse_password,
    );
    state.idempotency = idempotency;
    state.require_auth = args.require_auth;
    state.enable_demo_endpoints = args.enable_demo_endpoints;
    state.max_connections = args.max_connections;
    state.edge_threads = edge_threads;
    state.cors_origin = args.cors_origin;
    state.max_inflight_per_worker = args.max_inflight;
    state.max_inflight_per_tenant = args.max_inflight_per_tenant;
    state.tenant_inflight = tenant_inflight;
    state.optouts = optouts;
    state.billing = billing;
    state.credit_leases = credit_leases;
    state.enforce_credit_lease = args.enforce_credit_lease;
    state.callback_dispatcher = callback_dispatcher;
    state.fallback_dispatcher = fallback_dispatcher;
    state.oauth = oauth;
    state.oauth_required = args.oauth_required;
    state.oidc_verifier = oidc_verifier;
    state.capability_cache = capability_cache;
    state.telemetry = telemetry;
    state.wal_replay_remaining = wal_replay_remaining;
    state.smpp_required = smpp_required;
    state.smpp_connected_mask = smpp_connected_mask;
    let state = Arc::new(state);

    serve_until_asymmetric(
        listener,
        Arc::clone(&state),
        shutdown_signal(),
        Duration::from_secs(args.shutdown_drain_secs),
    )
    .await?;

    tracing::info!("shutting down pinned workers and flushing WAL shards");
    for w in &state.workers {
        w.shutdown();
    }
    if let Some(ref leases) = state.credit_leases {
        let reclaimed = leases.reclaim_all().await;
        if reclaimed > 0 {
            tracing::info!(reclaimed, "returned unspent leased credits to backing store");
        }
    }
    drop(state);
    Ok(())
}
