use std::net::SocketAddr;
use std::sync::Arc;

use clap::Parser;
use rbm_mock::{bind_listener, serve, MockMetrics};
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(name = "rbm-mock", about = "High-throughput HTTP/2 RBM Mock Server")]
struct Args {
    #[arg(long, default_value = "127.0.0.1:8081")]
    bind: SocketAddr,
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
    let metrics = Arc::new(MockMetrics::default());

    tracing::info!(addr = %local, "rbm-mock HTTP/2 server listening");
    serve(listener, metrics).await
}
