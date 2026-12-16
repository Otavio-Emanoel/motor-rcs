//! Persistent HTTP/2 connection pool to `rbm-mock` per worker thread.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http2::{self, SendRequest};
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::net::TcpStream;
use tokio::sync::Mutex;

/// Outcome of an RBM HTTP/2 dispatch attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RbmOutcome {
    Accepted,
    NoRcs,
    RetryableError(u16),
}

/// Pool of persistent HTTP/2 connections owned by a single worker runtime.
pub struct RbmClientPool {
    target: SocketAddr,
    conns: Vec<Mutex<Option<SendRequest<Full<Bytes>>>>>,
    next_idx: AtomicUsize,
}

impl RbmClientPool {
    /// Creates a pool with `size` persistent HTTP/2 slots targeting `target`.
    pub fn new(target: SocketAddr, size: usize) -> Self {
        let size = size.max(1);
        let mut conns = Vec::with_capacity(size);
        for _ in 0..size {
            conns.push(Mutex::new(None));
        }
        Self {
            target,
            conns,
            next_idx: AtomicUsize::new(0),
        }
    }

    /// Pre-warms all HTTP/2 connections in the pool.
    pub async fn warmup(&self) {
        for slot in &self.conns {
            let mut guard = slot.lock().await;
            if guard.is_none() {
                if let Ok(sender) = connect_h2(self.target).await {
                    *guard = Some(sender);
                }
            }
        }
    }

    /// Dispatches a message payload over a persistent HTTP/2 connection.
    pub async fn dispatch(&self, msg_id: &str, payload: Bytes) -> anyhow::Result<RbmOutcome> {
        let idx = self.next_idx.fetch_add(1, Ordering::Relaxed) % self.conns.len();
        let mut sender = {
            let mut guard = self.conns[idx].lock().await;
            let need_connect = match guard.as_ref() {
                Some(s) => s.is_closed(),
                None => true,
            };
            if need_connect {
                *guard = Some(connect_h2(self.target).await?);
            }
            guard.as_ref().unwrap().clone()
        };

        if let Err(_e) = sender.ready().await {
            let mut guard = self.conns[idx].lock().await;
            let fresh = connect_h2(self.target).await?;
            *guard = Some(fresh.clone());
            sender = fresh;
            sender.ready().await?;
        }

        let req = Request::builder()
            .method(Method::POST)
            .uri("/v1/phones/mock/agentMessages")
            .header("content-type", "application/json")
            .header("x-message-id", msg_id)
            .body(Full::new(payload))?;

        let resp = sender.send_request(req).await?;
        let status = resp.status();
        // Drain response body so the HTTP/2 stream completes cleanly.
        let mut body = resp.into_body();
        while let Some(frame) = body.frame().await {
            if frame.is_err() {
                break;
            }
        }

        if status.is_success() {
            Ok(RbmOutcome::Accepted)
        } else if status == StatusCode::UNPROCESSABLE_ENTITY || status == StatusCode::NOT_FOUND {
            Ok(RbmOutcome::NoRcs)
        } else {
            Ok(RbmOutcome::RetryableError(status.as_u16()))
        }
    }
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
        if let Err(err) = conn.await {
            tracing::debug!(error = %err, "RBM HTTP/2 pool connection closed");
        }
    });
    Ok(sender)
}
