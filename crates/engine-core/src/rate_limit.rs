//! Thread-local Token Bucket rate limiter per client without I/O or locks.

use std::collections::HashMap;
use std::time::Instant;

use xxhash_rust::xxh3::xxh3_64;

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

/// Thread-local per-client rate limiter (zero locks, zero I/O).
pub struct ThreadLocalRateLimiter {
    buckets: HashMap<u64, TokenBucket>,
    default_capacity: f64,
    default_refill_per_sec: f64,
}

impl ThreadLocalRateLimiter {
    /// Creates a thread-local rate limiter with default burst `capacity` and `refill_per_sec` TPS.
    pub fn new(capacity: f64, refill_per_sec: f64) -> Self {
        Self {
            buckets: HashMap::with_capacity(64),
            default_capacity: capacity,
            default_refill_per_sec: refill_per_sec,
        }
    }

    /// Checks and consumes `1.0` token for `client_id`.
    #[inline]
    pub fn allow(&mut self, client_id: &[u8]) -> bool {
        self.allow_with_rate(client_id, self.default_capacity, self.default_refill_per_sec)
    }

    /// Checks and consumes `1.0` token for `client_id` using an explicit per-tenant
    /// `burst` capacity and `tps` refill rate.
    #[inline]
    pub fn allow_with_rate(&mut self, client_id: &[u8], burst: f64, tps: f64) -> bool {
        let key = xxh3_64(client_id);
        let now = Instant::now();
        let cap = burst.max(1.0);
        let rate = tps.max(1.0);
        let bucket = self
            .buckets
            .entry(key)
            .or_insert_with(|| TokenBucket::new(cap, rate, now));
        if (bucket.capacity - cap).abs() > f64::EPSILON
            || (bucket.refill_per_sec - rate).abs() > f64::EPSILON
        {
            bucket.capacity = cap;
            bucket.refill_per_sec = rate;
            bucket.tokens = bucket.tokens.min(cap);
        }
        bucket.try_consume(1.0, now)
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
        // Burst exhausted
        assert!(!limiter.allow(client));

        // Different client has independent bucket
        assert!(limiter.allow(b"tenant-other"));

        // After 25ms at 100 tokens/s -> ~2.5 tokens refilled
        std::thread::sleep(Duration::from_millis(25));
        assert!(limiter.allow(client));
    }
}
