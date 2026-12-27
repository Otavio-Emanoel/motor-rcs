//! Thread-local Token Bucket rate limiter per client without I/O or locks,
//! with bounded bucket eviction to prevent memory exhaustion under spoofed client IDs.

use std::collections::VecDeque;
use std::time::Instant;

use xxhash_rust::xxh3::xxh3_64;

use crate::routing::{IdentityBuildHasher, U64Map};

const MAX_RATE_BUCKETS: usize = 4_096;

#[derive(Debug, Clone)]
struct TokenBucket {
    capacity: f64,
    tokens: f64,
    refill_per_sec: f64,
    last_refill: Instant,
}

impl TokenBucket {
    fn new(capacity: f64, refill_per_sec: f64, now: Instant) -> Self {
        Self {
            capacity,
            tokens: capacity,
            refill_per_sec,
            last_refill: now,
        }
    }

    #[inline]
    fn try_consume(&mut self, cost: f64, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last_refill).as_secs_f64();
        if elapsed > 0.0 {
            self.tokens = (self.tokens + elapsed * self.refill_per_sec).min(self.capacity);
            self.last_refill = now;
        }
        if self.tokens >= cost {
            self.tokens -= cost;
            true
        } else {
            false
        }
    }
}

/// Bounded thread-local per-client rate limiter (zero locks, zero I/O).
pub struct ThreadLocalRateLimiter {
    buckets: U64Map<TokenBucket>,
    order: VecDeque<u64>,
    max_buckets: usize,
    default_capacity: f64,
    default_refill_per_sec: f64,
}

impl ThreadLocalRateLimiter {
    /// Creates a thread-local rate limiter with default burst `capacity` and `refill_per_sec` TPS.
    pub fn new(capacity: f64, refill_per_sec: f64) -> Self {
        Self::with_max_buckets(capacity, refill_per_sec, MAX_RATE_BUCKETS)
    }

    /// Creates a thread-local rate limiter with an explicit upper bound on tracked client buckets.
    pub fn with_max_buckets(capacity: f64, refill_per_sec: f64, max_buckets: usize) -> Self {
        Self {
            buckets: U64Map::with_capacity_and_hasher(64, IdentityBuildHasher),
            order: VecDeque::with_capacity(64),
            max_buckets: max_buckets.max(1),
            default_capacity: capacity,
            default_refill_per_sec: refill_per_sec,
        }
    }

    /// Checks and consumes `1.0` token for `client_id`.
    #[inline]
    pub fn allow(&mut self, client_id: &[u8]) -> bool {
        self.allow_cost_with_rate(
            client_id,
            1.0,
            self.default_capacity,
            self.default_refill_per_sec,
        )
    }

    /// Checks and consumes `1.0` token for `client_id` using an explicit per-tenant
    /// `burst` capacity and `tps` refill rate.
    #[inline]
    pub fn allow_with_rate(&mut self, client_id: &[u8], burst: f64, tps: f64) -> bool {
        self.allow_cost_with_rate(client_id, 1.0, burst, tps)
    }

    /// Checks and consumes `cost` tokens (e.g. `batch_size`) for `client_id`.
    #[inline]
    pub fn allow_cost_with_rate(
        &mut self,
        client_id: &[u8],
        cost: f64,
        burst: f64,
        tps: f64,
    ) -> bool {
        if cost <= 0.0 {
            return true;
        }
        let key = xxh3_64(client_id);
        let now = Instant::now();
        let cap = burst.max(cost).max(1.0);
        let rate = tps.max(1.0);

        if let Some(bucket) = self.buckets.get_mut(&key) {
            if (bucket.capacity - cap).abs() > f64::EPSILON
                || (bucket.refill_per_sec - rate).abs() > f64::EPSILON
            {
                bucket.capacity = cap;
                bucket.refill_per_sec = rate;
                bucket.tokens = bucket.tokens.min(cap);
            }
            return bucket.try_consume(cost, now);
        }

        while self.buckets.len() >= self.max_buckets {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.buckets.remove(&oldest);
        }
        self.order.push_back(key);
        let mut bucket = TokenBucket::new(cap, rate, now);
        let allowed = bucket.try_consume(cost, now);
        self.buckets.insert(key, bucket);
        allowed
    }

    /// Returns the number of currently tracked client buckets.
    #[inline]
    pub fn len(&self) -> usize {
        self.buckets.len()
    }

    /// Returns `true` if no client buckets are tracked.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.buckets.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn token_bucket_enforces_burst_and_refills() {
        let mut limiter = ThreadLocalRateLimiter::new(3.0, 100.0);
        let client = b"tenant-acme";

        assert!(limiter.allow(client));
        assert!(limiter.allow(client));
        assert!(limiter.allow(client));
        assert!(!limiter.allow(client));

        assert!(limiter.allow(b"tenant-other"));

        std::thread::sleep(Duration::from_millis(25));
        assert!(limiter.allow(client));
    }

    #[test]
    fn bounds_bucket_count_and_charges_batch_cost() {
        let mut limiter = ThreadLocalRateLimiter::with_max_buckets(10.0, 10.0, 3);
        for i in 0..10 {
            let cid = format!("spoof-{i}");
            assert!(limiter.allow(cid.as_bytes()));
        }
        assert_eq!(limiter.len(), 3);

        assert!(limiter.allow_cost_with_rate(b"batch-tenant", 5.0, 6.0, 10.0));
        assert!(!limiter.allow_cost_with_rate(b"batch-tenant", 5.0, 6.0, 10.0));
    }
}
