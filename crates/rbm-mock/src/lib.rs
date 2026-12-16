//! High-throughput HTTP/2 RBM Mock Server responding `202 Accepted` from
//! static RAM buffers to avoid becoming a benchmark bottleneck.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http2;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::net::TcpListener;

/// Pre-allocated static response body for `202 Accepted`.
static ACCEPTED_JSON: &[u8] = br#"{"status":"ACCEPTED","channel":"RCS"}"#;
static HEALTH_OK: &[u8] = b"ok";
static NOT_FOUND: &[u8] = br#"{"error":"not_found"}"#;

/// Shared atomic counters for the RBM mock server.
#[derive(Default)]
pub struct MockMetrics {
    pub accepted_requests: AtomicU64,
}

async fn handle_request(
    req: Request<Incoming>,
    metrics: Arc<MockMetrics>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    match (req.method(), req.uri().path()) {
        (&Method::GET, "/health") => Ok(Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "text/plain")
            .body(Full::new(Bytes::from_static(HEALTH_OK)))
            .unwrap()),
        (&Method::GET, "/metrics") => {
            let count = metrics.accepted_requests.load(Ordering::Relaxed);
            let body = format!(r#"{{"accepted_requests":{count}}}"#);
            Ok(Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(body)))
                .unwrap())
        }
        (&Method::POST, _) => {
            // Drain incoming request frames without accumulating into a new buffer.
            let mut body = req.into_body();
            while let Some(frame) = body.frame().await {
                if frame.is_err() {
                    break;
                }
            }
            metrics.accepted_requests.fetch_add(1, Ordering::Relaxed);
            Ok(Response::builder()
                .status(StatusCode::ACCEPTED)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from_static(ACCEPTED_JSON)))
                .unwrap())
        }
        _ => Ok(Response::builder()
            .status(StatusCode::NOT_FOUND)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from_static(NOT_FOUND)))
            .unwrap()),
    }
}

/// Starts the HTTP/2 RBM mock server on an already-bound [`TcpListener`].
pub async fn serve(listener: TcpListener, metrics: Arc<MockMetrics>) -> anyhow::Result<()> {
    loop {
        let (stream, _peer) = listener.accept().await?;
        let _ = stream.set_nodelay(true);
        let io = TokioIo::new(stream);
        let metrics = Arc::clone(&metrics);

        tokio::spawn(async move {
            let mut builder = http2::Builder::new(TokioExecutor::new());
            builder
                .max_concurrent_streams(4096)
                .initial_stream_window_size(1024 * 1024)
                .initial_connection_window_size(8 * 1024 * 1024);

            let svc = service_fn(move |req| handle_request(req, Arc::clone(&metrics)));
            if let Err(err) = builder.serve_connection(io, svc).await {
                tracing::debug!(error = %err, "HTTP/2 connection closed");
            }
        });
    }
}

/// Binds to `addr` and returns the local address along with the listener.
pub async fn bind_listener(addr: SocketAddr) -> anyhow::Result<(TcpListener, SocketAddr)> {
    let listener = TcpListener::bind(addr).await?;
    let local = listener.local_addr()?;
    Ok((listener, local))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::client::conn::http2 as client_http2;

    #[tokio::test]
    async fn responds_202_accepted_over_http2() {
        let (listener, addr) = bind_listener("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let metrics = Arc::new(MockMetrics::default());
        let server_metrics = Arc::clone(&metrics);

        tokio::spawn(async move {
            let _ = serve(listener, server_metrics).await;
        });

        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream.set_nodelay(true).unwrap();
        let (mut sender, conn) = client_http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let req = Request::builder()
            .method(Method::POST)
            .uri("/v1/phones/+5511999990001/agentMessages")
            .body(Full::new(Bytes::from_static(br#"{"text":"hello"}"#)))
            .unwrap();

        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::ACCEPTED);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], ACCEPTED_JSON);
        assert_eq!(metrics.accepted_requests.load(Ordering::Relaxed), 1);
    }
}
