//! Strict Finite State Machine (FSM) for message lifecycle, HMAC-SHA512 webhook
//! verification, and RCS-to-SMS plain-text sanitization.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use hmac::{Hmac, Mac};
use sha2::Sha512;
use timing_wheel::TimerHandle;

/// Send-safe RAII permit tracking live tenant in-flight messages through the full
/// worker FSM lifecycle (released automatically on delivery, fallback, failure, or error).
pub struct TenantInflightPermit {
    counter: Arc<AtomicU64>,
    units: u64,
}

impl TenantInflightPermit {
    /// Atomically acquires `units` permits for `tenant` up to `limit` using read-first DashMap lookup.
    pub fn try_acquire(
        map: &dashmap::DashMap<String, Arc<AtomicU64>>,
        tenant: &str,
        units: u64,
        limit: u64,
    ) -> Option<Self> {
        if units == 0 {
            return None;
        }
        let counter = if let Some(existing) = map.get(tenant) {
            Arc::clone(existing.value())
        } else {
            Arc::clone(
                map.entry(tenant.to_string())
                    .or_insert_with(|| Arc::new(AtomicU64::new(0)))
                    .value(),
            )
        };
        loop {
            let cur = counter.load(Ordering::Acquire);
            let next = cur.saturating_add(units);
            if next > limit {
                return None;
            }
            if counter
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Some(Self { counter, units });
            }
            std::hint::spin_loop();
        }
    }

    /// Splits out a single-unit permit from a multi-unit batch permit (zero atomics).
    #[inline]
    pub fn split_one(&mut self) -> Option<Self> {
        if self.units == 0 {
            return None;
        }
        self.units -= 1;
        Some(Self {
            counter: Arc::clone(&self.counter),
            units: 1,
        })
    }
}

impl Drop for TenantInflightPermit {
    fn drop(&mut self) {
        if self.units > 0 {
            self.counter.fetch_sub(self.units, Ordering::AcqRel);
        }
    }
}

type HmacSha512 = Hmac<Sha512>;

/// Strict message lifecycle states.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageState {
    Queued,
    SentRcs,
    DeliveredRcs,
    ReadRcs,
    FallbackSms,
    SentSms,
    DeliveredSms,
    Failed,
}

/// Per-message state entry stored thread-locally in the owning worker.
pub struct MessageEntry {
    pub state: MessageState,
    pub msisdn: String,
    pub payload: bytes::Bytes,
    pub timer: Option<TimerHandle>,
    pub wal_seg_idx: u64,
    pub created_at: Instant,
    pub tenant_permit: Option<TenantInflightPermit>,
}

/// Outcome of applying an RCS webhook event to the FSM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebhookOutcome {
    Accepted(Option<TimerHandle>),
    Discarded,
}

impl MessageEntry {
    pub fn new(msisdn: String, payload: bytes::Bytes) -> Self {
        Self {
            state: MessageState::Queued,
            msisdn,
            payload,
            timer: None,
            wal_seg_idx: 0,
            created_at: Instant::now(),
            tenant_permit: None,
        }
    }

    /// Transitions `Queued -> SentRcs`.
    pub fn mark_sent_rcs(&mut self, timer: TimerHandle) -> bool {
        if self.state != MessageState::Queued {
            return false;
        }
        self.state = MessageState::SentRcs;
        self.timer = Some(timer);
        true
    }

    /// Handles an incoming RCS `DELIVERED` webhook.
    /// Returns `WebhookOutcome::Accepted(Option<TimerHandle>)` if accepted (with the timer to cancel),
    /// or `WebhookOutcome::Discarded` if the message already entered `FALLBACK_SMS`.
    pub fn on_rcs_delivered(&mut self) -> WebhookOutcome {
        match self.state {
            MessageState::Queued | MessageState::SentRcs => {
                self.state = MessageState::DeliveredRcs;
                WebhookOutcome::Accepted(self.timer.take())
            }
            MessageState::DeliveredRcs | MessageState::ReadRcs => WebhookOutcome::Accepted(None),
            MessageState::FallbackSms
            | MessageState::SentSms
            | MessageState::DeliveredSms
            | MessageState::Failed => WebhookOutcome::Discarded,
        }
    }

    /// Handles an incoming RCS `READ` webhook.
    pub fn on_rcs_read(&mut self) -> WebhookOutcome {
        match self.state {
            MessageState::SentRcs | MessageState::DeliveredRcs => {
                self.state = MessageState::ReadRcs;
                WebhookOutcome::Accepted(self.timer.take())
            }
            MessageState::ReadRcs => WebhookOutcome::Accepted(None),
            MessageState::Queued
            | MessageState::FallbackSms
            | MessageState::SentSms
            | MessageState::DeliveredSms
            | MessageState::Failed => WebhookOutcome::Discarded,
        }
    }

    /// Transitions `Queued | SentRcs -> FallbackSms` on timeout or RCS failure.
    /// Returns `Some(maybe_timer)` on valid transition (caller MUST cancel `maybe_timer`
    /// in the timing wheel to avoid orphan timers), or `None` if already confirmed/in fallback.
    pub fn trigger_fallback(&mut self) -> Option<Option<TimerHandle>> {
        match self.state {
            MessageState::Queued | MessageState::SentRcs => {
                self.state = MessageState::FallbackSms;
                Some(self.timer.take())
            }
            _ => None,
        }
    }

    /// Transitions `FallbackSms -> SentSms`.
    pub fn mark_sent_sms(&mut self) -> bool {
        if self.state == MessageState::FallbackSms {
            self.state = MessageState::SentSms;
            true
        } else {
            false
        }
    }

    /// Transitions `SentSms -> DeliveredSms`.
    pub fn mark_delivered_sms(&mut self) -> bool {
        if self.state == MessageState::SentSms {
            self.state = MessageState::DeliveredSms;
            true
        } else {
            false
        }
    }

    /// Transitions to `Failed` and returns any active timer handle to cancel.
    pub fn mark_failed(&mut self) -> Option<TimerHandle> {
        self.state = MessageState::Failed;
        self.timer.take()
    }
}

/// Builds a reusable pre-keyed HMAC-SHA512 state to avoid recomputing ipad/opad per webhook.
#[inline]
pub fn make_hmac_template(secret: &[u8]) -> HmacSha512 {
    HmacSha512::new_from_slice(secret).expect("HMAC accepts any key size")
}

/// Decodes a 128-char hex HMAC-SHA512 signature directly onto the stack (zero heap alloc).
#[inline]
pub fn decode_hmac_signature_hex(signature_hex: &str) -> Option<[u8; 64]> {
    hex_decode_64(signature_hex.trim())
}

/// Verifies an already-decoded 64-byte HMAC-SHA512 signature using a pre-keyed template
/// in constant time (zero heap alloc).
#[inline]
pub fn verify_hmac_sha512_decoded(
    template: &HmacSha512,
    body: &[u8],
    sig_bytes: &[u8; 64],
) -> bool {
    let mut mac = template.clone();
    mac.update(body);
    mac.verify_slice(sig_bytes).is_ok()
}

/// Verifies hex-encoded `X-Goog-Signature` (HMAC-SHA512) using a pre-keyed HMAC template
/// in constant time (stack-allocated, zero heap alloc).
#[inline]
pub fn verify_hmac_sha512_with_template(
    template: &HmacSha512,
    body: &[u8],
    signature_hex: &str,
) -> bool {
    let Some(sig_bytes) = decode_hmac_signature_hex(signature_hex) else {
        return false;
    };
    verify_hmac_sha512_decoded(template, body, &sig_bytes)
}

/// Verifies hex-encoded `X-Goog-Signature` (HMAC-SHA512) against raw body bytes
/// in constant time before any JSON decoding occurs (stack-allocated, zero heap alloc).
pub fn verify_hmac_sha512(secret: &[u8], body: &[u8], signature_hex: &str) -> bool {
    let template = make_hmac_template(secret);
    verify_hmac_sha512_with_template(&template, body, signature_hex)
}

#[inline]
fn hex_decode_64(hex: &str) -> Option<[u8; 64]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 128 {
        return None;
    }
    let mut out = [0u8; 64];
    for (dst, pair) in out.iter_mut().zip(bytes.chunks_exact(2)) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        *dst = (hi << 4) | lo;
    }
    Some(out)
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Extracts and sanitizes rich RCS JSON payload into plain SMS text (<= 160 chars).
pub fn rcs_payload_to_sms_text(payload: &[u8]) -> String {
    let raw = extract_json_field(payload, b"\"text\"")
        .or_else(|| extract_json_field(payload, b"\"description\""))
        .or_else(|| extract_json_field(payload, b"\"title\""))
        .or_else(|| extract_json_field(payload, b"\"body\""))
        .unwrap_or("Mensagem RCS");

    let mut sanitized = String::with_capacity(raw.len().min(160));
    for ch in raw.chars() {
        if sanitized.len() >= 160 {
            break;
        }
        if ch.is_control() {
            sanitized.push(' ');
        } else {
            sanitized.push(ch);
        }
    }
    sanitized
}

fn extract_json_field<'a>(data: &'a [u8], key: &[u8]) -> Option<&'a str> {
    let pos = data.windows(key.len()).position(|w| w == key)?;
    let mut i = pos + key.len();
    while i < data.len() && matches!(data[i], b' ' | b'\t' | b'\n' | b'\r' | b':') {
        i += 1;
    }
    if i >= data.len() || data[i] != b'"' {
        return None;
    }
    i += 1;
    let start = i;
    while i < data.len() && data[i] != b'"' {
        i += 1;
    }
    std::str::from_utf8(data.get(start..i)?).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use timing_wheel::TimingWheel;

    #[test]
    fn late_rcs_webhook_is_discarded_after_fallback_sms() {
        let mut wheel = TimingWheel::with_capacity(16);
        let handle = wheel.schedule(Duration::from_secs(30), "m1".to_string());
        let mut entry = MessageEntry::new("+5511999990001".into(), bytes::Bytes::from_static(b"{}"));

        assert!(entry.mark_sent_rcs(handle));
        assert_eq!(entry.trigger_fallback(), Some(Some(handle)));
        assert_eq!(entry.state, MessageState::FallbackSms);

        // Late RCS DELIVERED webhook must be rejected
        assert_eq!(entry.on_rcs_delivered(), WebhookOutcome::Discarded);
        assert_eq!(entry.on_rcs_read(), WebhookOutcome::Discarded);
        assert_eq!(entry.state, MessageState::FallbackSms);
    }

    #[test]
    fn rcs_confirmed_prevents_fallback() {
        let mut wheel = TimingWheel::with_capacity(16);
        let handle = wheel.schedule(Duration::from_secs(30), "m2".to_string());
        let mut entry = MessageEntry::new("+5511999990002".into(), bytes::Bytes::from_static(b"{}"));

        assert!(entry.mark_sent_rcs(handle));
        assert_eq!(entry.on_rcs_delivered(), WebhookOutcome::Accepted(Some(handle)));
        assert_eq!(entry.state, MessageState::DeliveredRcs);

        // Timeout cannot trigger fallback once RCS is delivered
        assert!(entry.trigger_fallback().is_none());
    }

    #[test]
    fn hmac_sha512_verification_works() {
        let secret = b"my-secret";
        let body = br#"{"messageId":"m1","eventType":"DELIVERED"}"#;
        let mut mac = HmacSha512::new_from_slice(secret).unwrap();
        mac.update(body);
        let sig_bytes = mac.finalize().into_bytes();
        let mut sig_hex = String::new();
        for b in sig_bytes {
            use std::fmt::Write;
            let _ = write!(&mut sig_hex, "{b:02x}");
        }

        assert!(verify_hmac_sha512(secret, body, &sig_hex));
        assert!(!verify_hmac_sha512(secret, b"tampered", &sig_hex));
        assert!(!verify_hmac_sha512(secret, body, "badhex"));
    }

    #[test]
    fn sanitizes_rich_rcs_to_plain_sms() {
        let payload = br#"{"msisdn":"+5511999990001","richCard":{"title":"Promo\nRelampago"}}"#;
        let sms = rcs_payload_to_sms_text(payload);
        assert_eq!(sms, "Promo\\nRelampago");
    }
}
