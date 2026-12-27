//! Internal Dead Letter Queue (DLQ) with min-heap scheduling (O(1) peek, O(K log N) pop),
//! bounded RAM capacity, Exponential Backoff + Full Jitter, and bounded dead-letter metadata ring.

use std::cmp::{Ordering, Reverse};
use std::collections::{BinaryHeap, VecDeque};
use std::time::{Duration, Instant};

use bytes::Bytes;

/// Default maximum pending retry items per worker DLQ.
pub const DEFAULT_MAX_DLQ_PENDING: usize = 16_384;
/// Maximum dead-letter metadata summaries retained for inspection (no payload bytes kept).
const MAX_DEAD_LETTER_RING: usize = 256;

/// Item queued in the DLQ for bounded retry.
#[derive(Debug, Clone)]
pub struct DlqItem {
    pub msg_id: String,
    pub msisdn: String,
    pub payload: Bytes,
    pub attempt: u32,
    pub next_retry_at: Instant,
}

/// Lightweight dead-letter audit record (zero payload retention).
#[derive(Debug, Clone)]
pub struct DeadLetterSummary {
    pub msg_id: String,
    pub attempt: u32,
    pub failed_at: Instant,
}

struct ScheduledItem {
    seq: u64,
    item: DlqItem,
}

impl PartialEq for ScheduledItem {
    fn eq(&self, other: &Self) -> bool {
        self.item.next_retry_at == other.item.next_retry_at && self.seq == other.seq
    }
}
impl Eq for ScheduledItem {}

impl PartialOrd for ScheduledItem {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ScheduledItem {
    fn cmp(&self, other: &Self) -> Ordering {
        self.item
            .next_retry_at
            .cmp(&other.item.next_retry_at)
            .then_with(|| self.seq.cmp(&other.seq))
    }
}

/// Thread-local Dead Letter Queue with min-heap backoff scheduling and bounded memory.
pub struct DeadLetterQueue {
    heap: BinaryHeap<Reverse<ScheduledItem>>,
    dead_ring: VecDeque<DeadLetterSummary>,
    dead_total: u64,
    base_delay_ms: u64,
    max_delay_ms: u64,
    max_attempts: u32,
    max_pending: usize,
    next_seq: u64,
    rng_state: u64,
}

impl DeadLetterQueue {
    pub fn new(base_delay_ms: u64, max_delay_ms: u64, max_attempts: u32) -> Self {
        Self::with_capacity(
            base_delay_ms,
            max_delay_ms,
            max_attempts,
            DEFAULT_MAX_DLQ_PENDING,
        )
    }

    pub fn with_capacity(
        base_delay_ms: u64,
        max_delay_ms: u64,
        max_attempts: u32,
        max_pending: usize,
    ) -> Self {
        Self {
            heap: BinaryHeap::new(),
            dead_ring: VecDeque::with_capacity(MAX_DEAD_LETTER_RING.min(32)),
            dead_total: 0,
            base_delay_ms: base_delay_ms.max(1),
            max_delay_ms: max_delay_ms.max(base_delay_ms.max(1)),
            max_attempts: max_attempts.max(1),
            max_pending: max_pending.max(1),
            next_seq: 0,
            rng_state: 0x9E37_79B9_7F4A_7C15,
        }
    }

    /// Computes `random(0, min(T_max, T_base * 2^attempt))` using Full Jitter.
    pub fn compute_backoff(&mut self, attempt: u32) -> Duration {
        let exp = self
            .base_delay_ms
            .saturating_mul(1u64.checked_shl(attempt.min(30)).unwrap_or(u64::MAX));
        let cap = exp.min(self.max_delay_ms);
        let modulus = cap.saturating_add(1);
        let jitter = if modulus == 0 {
            self.next_u64()
        } else {
            self.next_u64() % modulus
        };
        Duration::from_millis(jitter)
    }

    /// Enqueues a failed item for retry, or records a dead-letter summary if exhausted or full.
    /// Returns `true` if scheduled for retry, `false` if exhausted/rejected.
    pub fn push(&mut self, msg_id: String, msisdn: String, payload: Bytes, attempt: u32) -> bool {
        self.push_with_options(msg_id, msisdn, payload, attempt, None, true)
    }

    /// Enqueues a failed item with an optional minimum delay (e.g. `Retry-After`) and
    /// configurable dead-letter archiving (set `archive_on_exhaust = false` when falling back to SMS).
    pub fn push_with_options(
        &mut self,
        msg_id: String,
        msisdn: String,
        payload: Bytes,
        attempt: u32,
        min_delay: Option<Duration>,
        archive_on_exhaust: bool,
    ) -> bool {
        if attempt >= self.max_attempts || self.heap.len() >= self.max_pending {
            if archive_on_exhaust {
                self.record_dead(msg_id, attempt);
            }
            return false;
        }
        let jitter_delay = self.compute_backoff(attempt);
        let delay = match min_delay {
            Some(req) => jitter_delay.max(req.min(Duration::from_millis(self.max_delay_ms))),
            None => jitter_delay,
        };
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.heap.push(Reverse(ScheduledItem {
            seq,
            item: DlqItem {
                msg_id,
                msisdn,
                payload,
                attempt: attempt + 1,
                next_retry_at: Instant::now() + delay,
            },
        }));
        true
    }

    fn record_dead(&mut self, msg_id: String, attempt: u32) {
        self.dead_total = self.dead_total.saturating_add(1);
        if self.dead_ring.len() >= MAX_DEAD_LETTER_RING {
            self.dead_ring.pop_front();
        }
        self.dead_ring.push_back(DeadLetterSummary {
            msg_id,
            attempt,
            failed_at: Instant::now(),
        });
    }

    /// Pops all items whose `next_retry_at <= now` in O(1) when none are ready, O(K log N) otherwise.
    pub fn pop_ready(&mut self, out: &mut Vec<DlqItem>) {
        if self.heap.is_empty() {
            return;
        }
        let now = Instant::now();
        while let Some(Reverse(top)) = self.heap.peek() {
            if top.item.next_retry_at <= now {
                if let Some(Reverse(ready)) = self.heap.pop() {
                    out.push(ready.item);
                }
            } else {
                break;
            }
        }
    }

    #[inline]
    pub fn pending_len(&self) -> usize {
        self.heap.len()
    }

    #[inline]
    pub fn dead_len(&self) -> usize {
        self.dead_ring.len()
    }

    #[inline]
    pub fn dead_total(&self) -> u64 {
        self.dead_total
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
        assert_eq!(dlq.dead_total(), 1);
    }

    #[test]
    fn dead_ring_and_pending_capacity_are_strictly_bounded() {
        let mut dlq = DeadLetterQueue::with_capacity(50, 100, 2, 4);
        for i in 0..10 {
            let ok = dlq.push(
                format!("m-{i}"),
                "+5511999990001".into(),
                Bytes::from_static(b"{}"),
                0,
            );
            assert_eq!(ok, i < 4);
        }
        assert_eq!(dlq.pending_len(), 4);

        for i in 0..400 {
            assert!(!dlq.push(
                format!("dead-{i}"),
                "+5511999990001".into(),
                Bytes::from_static(b"{}"),
                2,
            ));
        }
        assert_eq!(dlq.dead_len(), MAX_DEAD_LETTER_RING);
        assert_eq!(dlq.dead_total(), 406);
    }
}
