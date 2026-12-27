//! Persistent HTTP/2 connection pool to `rbm-mock` per worker thread (lock-free `RefCell`).

use std::cell::{Cell, RefCell};
use std::net::SocketAddr;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http2::{self, SendRequest};
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::net::TcpStream;

/// Outcome of an RBM HTTP/2 dispatch attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RbmOutcome {
    Accepted,
    NoRcs,
    RetryableError(u16),
}

/// Pool of persistent HTTP/2 connections owned exclusively by a single worker runtime.
pub struct RbmClientPool {
    target: SocketAddr,
    conns: Vec<RefCell<Option<SendRequest<Full<Bytes>>>>>,
    next_idx: Cell<usize>,
}

impl RbmClientPool {
    /// Creates a pool with `size` persistent HTTP/2 slots targeting `target`.
    pub fn new(target: SocketAddr, size: usize) -> Self {
        let size = size.max(1);
        let mut conns = Vec::with_capacity(size);
        for _ in 0..size {
            conns.push(RefCell::new(None));
        }
        Self {
            target,
            conns,
            next_idx: Cell::new(0),
        }
    }

    /// Pre-warms all HTTP/2 connections in the pool.
    pub async fn warmup(&self) {
        for slot in &self.conns {
            if slot.borrow().is_none() {
                if let Ok(sender) = connect_h2(self.target).await {
                    *slot.borrow_mut() = Some(sender);
                }
            }
        }
    }

    /// Acquires (or reconnects) the next persistent HTTP/2 sender slot.
    async fn next_sender(&self) -> anyhow::Result<SendRequest<Full<Bytes>>> {
        let cur = self.next_idx.get();
        self.next_idx.set(cur.wrapping_add(1));
        let idx = cur % self.conns.len();

        let existing = {
            let slot = self.conns[idx].borrow();
            match slot.as_ref() {
                Some(s) if !s.is_closed() => Some(s.clone()),
                _ => None,
            }
        };

        let mut sender = match existing {
            Some(s) => s,
            None => {
                let fresh = connect_h2(self.target).await?;
                *self.conns[idx].borrow_mut() = Some(fresh.clone());
                fresh
            }
        };

        if sender.ready().await.is_err() {
            let fresh = connect_h2(self.target).await?;
            *self.conns[idx].borrow_mut() = Some(fresh.clone());
            sender = fresh;
            sender.ready().await?;
        }

        Ok(sender)
    }

    /// Dispatches a message payload over a persistent HTTP/2 connection (zero mutex lock).
    ///
    /// Includes `?messageId={msg_id}` on the query string so upstream RBM deduplicates
    /// crash-replayed messages, plus optional `x-rbm-ttl` aligned to the fallback timeout.
    pub async fn dispatch(
        &self,
        msg_id: &str,
        msisdn: &str,
        payload: Bytes,
        ttl_secs: Option<u64>,
    ) -> anyhow::Result<RbmOutcome> {
        let mut sender = self.next_sender().await?;
        let uri = format!("/v1/phones/{msisdn}/agentMessages?messageId={msg_id}");

        let mut builder = Request::builder()
            .method(Method::POST)
            .uri(&uri)
            .header("content-type", "application/json")
            .header("x-message-id", msg_id);
        if let Some(secs) = ttl_secs.filter(|&s| s > 0) {
            builder = builder.header("x-rbm-ttl", format!("{secs}s"));
        }
        let req = builder.body(Full::new(payload))?;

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

    /// Attempts to revoke an undelivered RBM message (`DELETE .../agentMessages/{msg_id}`)
    /// before triggering SMS fallback so the handset does not receive both channels.
    pub async fn revoke(&self, msisdn: &str, msg_id: &str) -> anyhow::Result<bool> {
        let fut = async {
            let mut sender = self.next_sender().await?;
            let uri = format!("/v1/phones/{msisdn}/agentMessages/{msg_id}");
            let req = Request::builder()
                .method(Method::DELETE)
                .uri(&uri)
                .header("x-message-id", msg_id)
                .body(Full::new(Bytes::new()))?;
            let resp = sender.send_request(req).await?;
            let ok = resp.status().is_success();
            let mut body = resp.into_body();
            while let Some(frame) = body.frame().await {
                if frame.is_err() {
                    break;
                }
            }
            Ok::<bool, anyhow::Error>(ok)
        };
        tokio::time::timeout(std::time::Duration::from_millis(250), fut)
            .await
            .map_err(|_| anyhow::anyhow!("RBM revoke timed out"))?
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
