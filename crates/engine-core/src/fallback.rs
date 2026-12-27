//! Multichannel fallback policy resolution and non-blocking dispatcher for
//! secondary delivery channels when RCS is unavailable.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, Semaphore};

use crate::callback_dispatcher::{post_json_http1_with_policy, sanitize_url_for_log};

const FALLBACK_QUEUE_CAPACITY: usize = 16_384;
const FALLBACK_HTTP_CONCURRENCY: usize = 8;

/// Supported fallback channels for undelivered RCS messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FallbackChannel {
    None,
    #[default]
    Sms,
    Whatsapp,
    Email,
}

/// Per-message fallback policy attached to an outbound messaging request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FallbackPolicy {
    #[serde(default = "default_enabled_fallback")]
    pub enabled_fallback: bool,
    #[serde(default)]
    pub channel: FallbackChannel,
    #[serde(default)]
    pub fallback_body: Option<String>,
    #[serde(default)]
    pub fallback_template_id: Option<String>,
}

fn default_enabled_fallback() -> bool {
    true
}

impl Default for FallbackPolicy {
    fn default() -> Self {
        Self {
            enabled_fallback: true,
            channel: FallbackChannel::Sms,
            fallback_body: None,
            fallback_template_id: None,
        }
    }
}

/// Resolves the effective fallback channel for a message.
///
/// Evaluation order:
/// 1. If `!agent_enabled || !msg_policy.enabled_fallback` -> [`FallbackChannel::None`].
/// 2. If `msg_policy.channel == FallbackChannel::None` -> [`FallbackChannel::None`] (anti-loop).
/// 3. Explicit `Whatsapp` or `Email` -> that channel.
/// 4. `Sms` with `fallback_body.is_some()` or `fallback_template_id.is_some()` -> [`FallbackChannel::Sms`].
/// 5. Default without explicit body/template -> [`FallbackChannel::Sms`] when
///    `is_plain_text && text_len <= 160`, otherwise [`FallbackChannel::None`].
pub fn resolve_fallback_channel(
    agent_enabled: bool,
    msg_policy: &FallbackPolicy,
    is_plain_text: bool,
    text_len: usize,
) -> FallbackChannel {
    if !agent_enabled || !msg_policy.enabled_fallback {
        return FallbackChannel::None;
    }

    match msg_policy.channel {
        FallbackChannel::None => FallbackChannel::None,
        FallbackChannel::Whatsapp => FallbackChannel::Whatsapp,
        FallbackChannel::Email => FallbackChannel::Email,
        FallbackChannel::Sms => {
            if msg_policy.fallback_body.is_some() || msg_policy.fallback_template_id.is_some() {
                FallbackChannel::Sms
            } else if is_plain_text && text_len <= 160 {
                FallbackChannel::Sms
            } else {
                FallbackChannel::None
            }
        }
    }
}

struct FallbackHttpJob {
    url: String,
    payload: Bytes,
}

/// Non-blocking dispatcher tracking fallback outcomes and optionally forwarding
/// secondary-channel requests over a bounded HTTP queue.
pub struct MultichannelFallbackDispatcher {
    pub whatsapp_url: Option<String>,
    pub email_url: Option<String>,
    allow_private_ips: bool,
    tx: Option<mpsc::Sender<FallbackHttpJob>>,
    pub fallback_sms: AtomicU64,
    pub fallback_whatsapp: AtomicU64,
    pub fallback_email: AtomicU64,
    pub fallback_skipped: AtomicU64,
}

impl MultichannelFallbackDispatcher {
    /// Creates a dispatcher with optional HTTP endpoints for secondary channels.
    /// Defaults to `allow_private_ips = true` for backward compatibility with local tests;
    /// production entrypoints should use [`Self::new_with_policy`].
    pub fn new(whatsapp_url: Option<String>, email_url: Option<String>) -> Arc<Self> {
        Self::new_with_policy(whatsapp_url, email_url, true)
    }

    /// Creates a dispatcher with explicit SSRF policy for secondary-channel HTTP calls.
    pub fn new_with_policy(
        whatsapp_url: Option<String>,
        email_url: Option<String>,
        allow_private_ips: bool,
    ) -> Arc<Self> {
        let needs_http = whatsapp_url.is_some() || email_url.is_some();
        let (tx, maybe_rx) = if needs_http && tokio::runtime::Handle::try_current().is_ok() {
            let (tx, rx) = mpsc::channel(FALLBACK_QUEUE_CAPACITY);
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };

        let dispatcher = Arc::new(Self {
            whatsapp_url,
            email_url,
            allow_private_ips,
            tx,
            fallback_sms: AtomicU64::new(0),
            fallback_whatsapp: AtomicU64::new(0),
            fallback_email: AtomicU64::new(0),
            fallback_skipped: AtomicU64::new(0),
        });

        if let Some(rx) = maybe_rx {
            let weak = Arc::downgrade(&dispatcher);
            tokio::spawn(async move {
                run_http_worker(rx, weak, allow_private_ips).await;
            });
        }

        dispatcher
    }

    /// Returns whether private/loopback webhook destinations are permitted.
    #[inline]
    pub fn allow_private_ips(&self) -> bool {
        self.allow_private_ips
    }

    /// Increments the SMS fallback counter.
    pub fn record_sms(&self) {
        self.fallback_sms.fetch_add(1, Ordering::Relaxed);
    }

    /// Increments the skipped fallback counter.
    pub fn record_skipped(&self) {
        self.fallback_skipped.fetch_add(1, Ordering::Relaxed);
    }

    /// Dispatches a fallback message on the secondary messaging channel.
    pub fn dispatch_whatsapp(&self, msg_id: &str, msisdn: &str, body: &str) {
        self.dispatch_secondary(
            "whatsapp",
            self.whatsapp_url.as_deref(),
            &self.fallback_whatsapp,
            msg_id,
            msisdn,
            body,
        );
    }

    /// Dispatches a fallback message on the email channel.
    pub fn dispatch_email(&self, msg_id: &str, msisdn: &str, body: &str) {
        self.dispatch_secondary(
            "email",
            self.email_url.as_deref(),
            &self.fallback_email,
            msg_id,
            msisdn,
            body,
        );
    }

    fn dispatch_secondary(
        &self,
        channel: &'static str,
        url: Option<&str>,
        counter: &AtomicU64,
        msg_id: &str,
        msisdn: &str,
        body: &str,
    ) {
        let Some(target_url) = url else {
            counter.fetch_add(1, Ordering::Relaxed);
            return;
        };

        let Some(tx) = self.tx.as_ref() else {
            tracing::debug!(
                channel,
                message_id = msg_id,
                "fallback HTTP queue unavailable without active runtime; recording counter only"
            );
            counter.fetch_add(1, Ordering::Relaxed);
            return;
        };

        let payload_json = serde_json::json!({
            "channel": channel,
            "message_id": msg_id,
            "msisdn": msisdn,
            "body": body,
        });
        let Ok(bytes) = serde_json::to_vec(&payload_json).map(Bytes::from) else {
            self.fallback_skipped.fetch_add(1, Ordering::Relaxed);
            return;
        };

        let job = FallbackHttpJob {
            url: target_url.to_string(),
            payload: bytes,
        };
        match tx.try_send(job) {
            Ok(()) => {
                counter.fetch_add(1, Ordering::Relaxed);
            }
            Err(_) => {
                tracing::warn!(channel, message_id = msg_id, "fallback HTTP queue full; dropping");
                self.fallback_skipped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

async fn run_http_worker(
    mut rx: mpsc::Receiver<FallbackHttpJob>,
    weak: Weak<MultichannelFallbackDispatcher>,
    allow_private_ips: bool,
) {
    let sem = Arc::new(Semaphore::new(FALLBACK_HTTP_CONCURRENCY));
    while let Some(job) = rx.recv().await {
        if weak.strong_count() == 0 {
            break;
        }
        let Ok(permit) = Arc::clone(&sem).acquire_owned().await else {
            break;
        };
        tokio::spawn(async move {
            let empty_headers = HashMap::new();
            let safe_url = sanitize_url_for_log(&job.url);
            match post_json_http1_with_policy(
                &job.url,
                &empty_headers,
                job.payload,
                None,
                allow_private_ips,
            )
            .await
            {
                Ok(status) if status.is_success() => {}
                Ok(status) => {
                    tracing::debug!(
                        url = %safe_url,
                        status = status.as_u16(),
                        "fallback endpoint returned non-success status"
                    );
                }
                Err(err) => {
                    tracing::debug!(url = %safe_url, error = ?err, "fallback HTTP dispatch failed");
                }
            }
            drop(permit);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn fallback_channel_serde_uses_lowercase() {
        assert_eq!(serde_json::to_string(&FallbackChannel::None).unwrap(), r#""none""#);
        assert_eq!(serde_json::to_string(&FallbackChannel::Sms).unwrap(), r#""sms""#);
        assert_eq!(
            serde_json::to_string(&FallbackChannel::Whatsapp).unwrap(),
            r#""whatsapp""#
        );
        assert_eq!(serde_json::to_string(&FallbackChannel::Email).unwrap(), r#""email""#);
        assert_eq!(FallbackChannel::default(), FallbackChannel::Sms);
    }

    #[test]
    fn resolve_respects_agent_and_message_disable_flags() {
        let policy = FallbackPolicy::default();
        assert_eq!(
            resolve_fallback_channel(false, &policy, true, 40),
            FallbackChannel::None
        );

        let disabled = FallbackPolicy {
            enabled_fallback: false,
            ..FallbackPolicy::default()
        };
        assert_eq!(
            resolve_fallback_channel(true, &disabled, true, 40),
            FallbackChannel::None
        );

        let none_channel = FallbackPolicy {
            enabled_fallback: true,
            channel: FallbackChannel::None,
            fallback_body: Some("override".to_string()),
            fallback_template_id: None,
        };
        assert_eq!(
            resolve_fallback_channel(true, &none_channel, true, 40),
            FallbackChannel::None
        );
    }

    #[test]
    fn resolve_routes_whatsapp_and_email_unconditionally_when_enabled() {
        let wa = FallbackPolicy {
            channel: FallbackChannel::Whatsapp,
            ..FallbackPolicy::default()
        };
        assert_eq!(
            resolve_fallback_channel(true, &wa, false, 500),
            FallbackChannel::Whatsapp
        );

        let email = FallbackPolicy {
            channel: FallbackChannel::Email,
            ..FallbackPolicy::default()
        };
        assert_eq!(
            resolve_fallback_channel(true, &email, false, 500),
            FallbackChannel::Email
        );
    }

    #[test]
    fn resolve_sms_explicit_and_default_length_rules() {
        let default_policy = FallbackPolicy::default();
        assert_eq!(
            resolve_fallback_channel(true, &default_policy, true, 0),
            FallbackChannel::Sms
        );
        assert_eq!(
            resolve_fallback_channel(true, &default_policy, true, 160),
            FallbackChannel::Sms
        );
        assert_eq!(
            resolve_fallback_channel(true, &default_policy, true, 161),
            FallbackChannel::None
        );
        assert_eq!(
            resolve_fallback_channel(true, &default_policy, false, 50),
            FallbackChannel::None
        );

        let explicit_body = FallbackPolicy {
            fallback_body: Some("Short SMS body".to_string()),
            ..FallbackPolicy::default()
        };
        assert_eq!(
            resolve_fallback_channel(true, &explicit_body, false, 400),
            FallbackChannel::Sms
        );

        let explicit_template = FallbackPolicy {
            fallback_template_id: Some("tpl-001".to_string()),
            ..FallbackPolicy::default()
        };
        assert_eq!(
            resolve_fallback_channel(true, &explicit_template, false, 400),
            FallbackChannel::Sms
        );
    }

    #[test]
    fn dispatcher_mock_mode_updates_all_counters() {
        let d = MultichannelFallbackDispatcher::new(None, None);
        d.record_sms();
        d.record_sms();
        d.record_skipped();
        d.dispatch_whatsapp("m1", "+5511999990001", "hello");
        d.dispatch_email("m2", "+5511999990002", "world");

        assert_eq!(d.fallback_sms.load(Ordering::Relaxed), 2);
        assert_eq!(d.fallback_skipped.load(Ordering::Relaxed), 1);
        assert_eq!(d.fallback_whatsapp.load(Ordering::Relaxed), 1);
        assert_eq!(d.fallback_email.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn dispatcher_posts_to_configured_http_endpoint() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<String>();

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = Vec::with_capacity(2048);
            let mut tmp = [0u8; 1024];
            let header_end = loop {
                let n = stream.read(&mut tmp).await.unwrap();
                assert!(n > 0, "unexpected EOF before header terminator");
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos;
                }
            };
            let header_text = String::from_utf8_lossy(&buf[..header_end]);
            let content_len = header_text
                .lines()
                .find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    if k.trim().eq_ignore_ascii_case("content-length") {
                        v.trim().parse::<usize>().ok()
                    } else {
                        None
                    }
                })
                .unwrap_or(0);
            let total_len = header_end + 4 + content_len;
            while buf.len() < total_len {
                let n = stream.read(&mut tmp).await.unwrap();
                assert!(n > 0, "unexpected EOF reading body");
                buf.extend_from_slice(&tmp[..n]);
            }
            let req = String::from_utf8_lossy(&buf[..total_len]).into_owned();
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .unwrap();
            let _ = stream.shutdown().await;
            let _ = tx.send(req);
        });

        let url = format!("http://{addr}/fallback/secondary");
        let dispatcher = MultichannelFallbackDispatcher::new(Some(url), None);
        dispatcher.dispatch_whatsapp("msg-fb-1", "+5511988880000", "fallback text");

        assert_eq!(dispatcher.fallback_whatsapp.load(Ordering::Relaxed), 1);
        let raw_req = tokio::time::timeout(Duration::from_secs(2), rx)
            .await
            .expect("endpoint should receive POST")
            .unwrap();
        server.await.unwrap();

        assert!(raw_req.starts_with("POST /fallback/secondary HTTP/1.1"));
        assert!(raw_req.contains(r#""channel":"whatsapp""#));
        assert!(raw_req.contains(r#""message_id":"msg-fb-1""#));
        assert!(raw_req.contains(r#""msisdn":"+5511988880000""#));
    }
}
