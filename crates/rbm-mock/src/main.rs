use std::net::SocketAddr;
use std::sync::Arc;

use clap::Parser;
use rbm_mock::{bind_listener, serve, ChaosConfig, MockState};
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(name = "rbm-mock", about = "HTTP/2 RBM Mock Server with Webhooks and Chaos")]
struct Args {
    /// Built-in HTTP healthcheck probe mode (exits 0 on HTTP 200, non-zero otherwise).
    #[arg(long)]
    healthcheck: Option<String>,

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

fn run_http_healthcheck(url: &str) -> anyhow::Result<()> {
    use std::io::{Read, Write};
    use std::net::ToSocketAddrs;
    use std::time::Duration;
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

#[tokio::main(flavor = "multi_thread")]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    if let Some(ref url) = args.healthcheck {
        return run_http_healthcheck(url);
    }
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();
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
