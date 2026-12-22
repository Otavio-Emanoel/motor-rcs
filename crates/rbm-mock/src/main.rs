use std::net::SocketAddr;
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

    /// Fraction of delivered messages emitting a READ webhook (0.0..=1.0).
    #[arg(long, default_value_t = 0.0)]
    read_rate: f64,

    /// Fraction of delivered messages emitting a customer USER_MESSAGE reply (0.0..=1.0).
    #[arg(long, default_value_t = 0.0)]
    reply_rate: f64,

    /// Fraction of delivered messages emitting a second USER_MESSAGE turn (0.0..=1.0).
    #[arg(long, default_value_t = 0.0)]
    multi_reply_rate: f64,

    /// Wrap outgoing webhooks in Cloud Pub/Sub push envelope JSON.
    #[arg(long, default_value_t = false)]
    pubsub_envelope: bool,

    /// Fraction of delivered messages emitting a CLICK webhook (0.0..=1.0).
    #[arg(long, default_value_t = 0.0)]
    click_rate: f64,

    /// Fraction of accepted messages emitting TTL_EXPIRATION_REVOKED instead of delivery events (0.0..=1.0).
    #[arg(long, default_value_t = 0.0)]
    ttl_revoke_rate: f64,

    /// Return HTTP 404 {"error":"User not reachable"} instead of 422 for NoRcs numbers.
    #[arg(long, default_value_t = false)]
    use_404_for_no_rcs: bool,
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
    let state = Arc::new(MockState::new(ChaosConfig {
        artificial_latency_ms: args.artificial_latency_ms,
        error_429_rate: args.error_429_rate,
        error_503_rate: args.error_503_rate,
        drop_ack_rate: args.drop_ack_rate,
        late_ack_rate: args.late_ack_rate,
        late_ack_delay_ms: args.late_ack_delay_ms,
        webhook_target: args.webhook_target.clone(),
        hmac_secret: args.hmac_secret,
        send_read_receipt: false,
        read_rate: args.read_rate,
        reply_rate: args.reply_rate,
        multi_reply_rate: args.multi_reply_rate,
        pubsub_envelope: args.pubsub_envelope,
        click_rate: args.click_rate,
        ttl_revoke_rate: args.ttl_revoke_rate,
        use_404_for_no_rcs: args.use_404_for_no_rcs,
    }));

    tracing::info!(addr = %local, webhook_target = ?args.webhook_target, "rbm-mock HTTP/2 server listening");
    serve(listener, state).await
}
