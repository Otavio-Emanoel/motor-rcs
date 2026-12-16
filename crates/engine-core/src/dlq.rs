//! Internal Dead Letter Queue (DLQ) with Exponential Backoff + Full Jitter:
//! `t_retry = random(0, min(T_max, T_base * 2^attempt))`.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use bytes::Bytes;

/// Item queued in the DLQ for bounded retry.
#[derive(Debug, Clone)]
pub struct DlqItem {
    pub msg_id: String,
    pub msisdn: String,
    pub payload: Bytes,
    pub attempt: u32,
    pub next_retry_at: Instant,
}

/// Thread-local Dead Letter Queue with Exponential Backoff + Full Jitter.
pub struct DeadLetterQueue {
    queue: VecDeque<DlqItem>,
    dead_letters: Vec<DlqItem>,
    base_delay_ms: u64,
    max_delay_ms: u64,
    max_attempts: u32,
    rng_state: u64,
}

impl DeadLetterQueue {
    pub fn new(base_delay_ms: u64, max_delay_ms: u64, max_attempts: u32) -> Self {
        Self {
            queue: VecDeque::new(),
            dead_letters: Vec::new(),
            base_delay_ms: base_delay_ms.max(1),
            max_delay_ms: max_delay_ms.max(base_delay_ms.max(1)),
            max_attempts: max_attempts.max(1),
            rng_state: 0x9E37_79B9_7F4A_7C15,
        }
    }

    /// Computes `random(0, min(T_max, T_base * 2^attempt))` using Full Jitter.
    pub fn compute_backoff(&mut self, attempt: u32) -> Duration {
        let exp = self
            .base_delay_ms
            .saturating_mul(1u64.checked_shl(attempt.min(30)).unwrap_or(u64::MAX));
        let cap = exp.min(self.max_delay_ms);
        let jitter = self.next_u64() % (cap + 1);
        Duration::from_millis(jitter)
    }

    /// Enqueues a failed item for retry, or moves it to permanent dead-letters if `attempt >= max_attempts`.
    /// Returns `true` if scheduled for retry, `false` if permanently failed.
    pub fn push(&mut self, msg_id: String, msisdn: String, payload: Bytes, attempt: u32) -> bool {
        if attempt >= self.max_attempts {
            self.dead_letters.push(DlqItem {
                msg_id,
                msisdn,
                payload,
                attempt,
                next_retry_at: Instant::now(),
            });
            return false;
        }
        let delay = self.compute_backoff(attempt);
        self.queue.push_back(DlqItem {
            msg_id,
            msisdn,
            payload,
            attempt: attempt + 1,
            next_retry_at: Instant::now() + delay,
        });
        true
    }

    /// Pops all items whose `next_retry_at <= now`.
    pub fn pop_ready(&mut self, out: &mut Vec<DlqItem>) {
        let now = Instant::now();
        let mut remaining = VecDeque::with_capacity(self.queue.len());
        while let Some(item) = self.queue.pop_front() {
            if item.next_retry_at <= now {
                out.push(item);
            } else {
                remaining.push_back(item);
            }
        }
        self.queue = remaining;
    }

    pub fn pending_len(&self) -> usize {
        self.queue.len()
    }

    pub fn dead_len(&self) -> usize {
        self.dead_letters.len()
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.rng_state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.rng_state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_jitter_stays_within_bounds_and_exhausts_max_attempts() {
        let mut dlq = DeadLetterQueue::new(10, 100, 3);
        for attempt in 0..5 {
            let d = dlq.compute_backoff(attempt);
            let max_cap = (10u64.saturating_mul(1 << attempt)).min(100);
            assert!(d.as_millis() as u64 <= max_cap);
        }

        assert!(dlq.push("m1".into(), "+5511999990001".into(), Bytes::from_static(b"{}"), 0));
        assert!(dlq.push("m1".into(), "+5511999990001".into(), Bytes::from_static(b"{}"), 2));
        // attempt == max_attempts -> permanently dead-lettered
        assert!(!dlq.push("m1".into(), "+5511999990001".into(), Bytes::from_static(b"{}"), 3));
        assert_eq!(dlq.dead_len(), 1);
    }
}
