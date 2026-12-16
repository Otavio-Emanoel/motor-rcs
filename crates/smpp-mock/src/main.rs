use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use smpp_mock::{bind_listener, serve, SmppMockMetrics};
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(name = "smpp-mock", about = "SMPP 3.4 SMSC Simulator")]
struct Args {
    #[arg(long)]
    bind: Option<SocketAddr>,

    #[arg(long, default_value_t = 2)]
    dlr_delay_ms: u64,
}

#[tokio::main(flavor = "multi_thread")]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let args = Args::parse();
    let bind_addr: SocketAddr = match args.bind {
        Some(addr) => addr,
        None => std::env::var("SMPP_BIND")
            .unwrap_or_else(|_| "127.0.0.1:2775".to_string())
            .parse()?,
    };
    let (listener, local) = bind_listener(bind_addr).await?;
    let metrics = Arc::new(SmppMockMetrics::default());

    tracing::info!(addr = %local, dlr_delay_ms = args.dlr_delay_ms, "smpp-mock listening");
    serve(listener, metrics, Duration::from_millis(args.dlr_delay_ms)).await
}
