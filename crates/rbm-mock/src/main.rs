use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::Arc;

use clap::Parser;
use rbm_mock::{bind_listener, serve, ChaosConfig, MockState};
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(name = "rbm-mock", about = "HTTP/2 RBM Mock Server with Webhooks and Chaos")]
struct Args {
    #[arg(long, default_value = "127.0.0.1:8081")]
    bind: SocketAddr,

    #[arg(long)]
    webhook_target: Option<String>,

    #[arg(long, default_value = "motor-rcs-rbm-secret")]
    hmac_secret: String,

    #[arg(long, default_value_t = 0)]
    artificial_latency_ms: u64,

    #[arg(long, default_value_t = 0.0)]
    error_429_rate: f64,

    #[arg(long, default_value_t = 0.0)]
    error_503_rate: f64,

    #[arg(long, default_value_t = 0.0)]
    drop_ack_rate: f64,

    #[arg(long, default_value_t = 0.0)]
    late_ack_rate: f64,

    #[arg(long, default_value_t = 500)]
    late_ack_delay_ms: u64,
}

#[tokio::main(flavor = "multi_thread")]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let args = Args::parse();
    let (listener, local) = bind_listener(args.bind).await?;
    let webhook_target = match args.webhook_target {
        Some(ref s) => Some(
            s.to_socket_addrs()?
                .next()
                .ok_or_else(|| anyhow::anyhow!("failed to resolve webhook_target: {s}"))?,
        ),
        None => None,
    };

    let state = Arc::new(MockState::new(ChaosConfig {
        artificial_latency_ms: args.artificial_latency_ms,
        error_429_rate: args.error_429_rate,
        error_503_rate: args.error_503_rate,
        drop_ack_rate: args.drop_ack_rate,
        late_ack_rate: args.late_ack_rate,
        late_ack_delay_ms: args.late_ack_delay_ms,
        webhook_target,
        hmac_secret: args.hmac_secret,
        send_read_receipt: false,
    }));

    tracing::info!(addr = %local, webhook_target = ?webhook_target, "rbm-mock HTTP/2 server listening");
    serve(listener, state).await
}
