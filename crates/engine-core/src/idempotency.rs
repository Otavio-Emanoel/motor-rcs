//! Rotating Bloom Filter in RAM for UUIDv7 `Idempotency-Key` deduplication
//! with an exact `u128` hash set tie-breaker on Bloom filter hits.

use std::collections::HashSet;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use fastbloom::BloomFilter;
use uuid::Uuid;
use xxhash_rust::xxh3::xxh3_64;

const NUM_SHARDS: usize = 16;

struct BloomShard {
    primary: BloomFilter,
    secondary: BloomFilter,
    primary_exact: HashSet<u128>,
    secondary_exact: HashSet<u128>,
    last_rotated: Instant,
    rotation_interval: Duration,
    expected_items: usize,
    false_pos_rate: f64,
}

impl BloomShard {
    fn new(expected_items: usize, false_pos_rate: f64, rotation_interval: Duration) -> Self {
        Self {
            primary: BloomFilter::with_false_pos(false_pos_rate).expected_items(expected_items),
            secondary: BloomFilter::with_false_pos(false_pos_rate).expected_items(expected_items),
            primary_exact: HashSet::with_capacity(expected_items.min(16_384)),
            secondary_exact: HashSet::new(),
            last_rotated: Instant::now(),
            rotation_interval,
            expected_items,
            false_pos_rate,
        }
    }

    fn maybe_rotate(&mut self) {
        if self.last_rotated.elapsed() >= self.rotation_interval {
            self.rotate();
        }
    }

    fn rotate(&mut self) {
        let fresh_bloom =
            BloomFilter::with_false_pos(self.false_pos_rate).expected_items(self.expected_items);
        self.secondary = std::mem::replace(&mut self.primary, fresh_bloom);
        self.secondary_exact = std::mem::take(&mut self.primary_exact);
        self.last_rotated = Instant::now();
    }

    fn check_and_insert(&mut self, key: u128) -> bool {
        self.maybe_rotate();

        let might_exist = self.primary.contains(&key) || self.secondary.contains(&key);
        if might_exist
            && (self.primary_exact.contains(&key) || self.secondary_exact.contains(&key))
        {
            return false; // Confirmed duplicate
        }

        self.primary.insert(&key);
        self.primary_exact.insert(key);
        true
    }
}

/// Sharded Rotating Bloom Filter for low-contention concurrent idempotency checks.
pub struct RotatingIdempotencyFilter {
    shards: Vec<Mutex<BloomShard>>,
}

impl RotatingIdempotencyFilter {
    /// Creates a new sharded rotating filter.
    pub fn new(expected_items_total: usize, false_pos_rate: f64, rotation_interval: Duration) -> Self {
        let per_shard = (expected_items_total / NUM_SHARDS).max(256);
        let mut shards = Vec::with_capacity(NUM_SHARDS);
        for _ in 0..NUM_SHARDS {
            shards.push(Mutex::new(BloomShard::new(
                per_shard,
                false_pos_rate,
                rotation_interval,
            )));
        }
        Self { shards }
    }

    /// Parses `Idempotency-Key` bytes (UUIDv7 preferred, falls back to XXH3 hash)
    /// and returns `true` if the key is new, or `false` if it is a duplicate.
    #[inline]
    pub fn check_and_insert(&self, raw_key: &[u8]) -> bool {
        let key_u128 = parse_key_u128(raw_key);
        let shard_idx = (key_u128 as usize) & (NUM_SHARDS - 1);
        let mut shard = self.shards[shard_idx].lock().unwrap();
        shard.check_and_insert(key_u128)
    }

    /// Computes the deterministic `u128` hash stored in the WAL for `Idempotency-Key`.
    #[inline]
    pub fn hash_key(raw_key: &[u8]) -> u128 {
        parse_key_u128(raw_key)
    }

    /// Hydrates a previously persisted `Idempotency-Key` hash into the primary window
    /// on boot (e.g. during `--wal-replay`) so recent retries remain deduplicated.
    #[inline]
    pub fn hydrate_hash(&self, key_u128: u128) {
        let shard_idx = (key_u128 as usize) & (NUM_SHARDS - 1);
        let mut shard = self.shards[shard_idx].lock().unwrap();
        shard.primary.insert(&key_u128);
        shard.primary_exact.insert(key_u128);
    }

    /// Forces rotation on all shards (useful for deterministic testing).
    pub fn force_rotate(&self) {
        for shard in &self.shards {
            shard.lock().unwrap().rotate();
        }
    }
}

#[inline]
fn parse_key_u128(raw: &[u8]) -> u128 {
    if let Ok(s) = std::str::from_utf8(raw) {
        if let Ok(uuid) = Uuid::parse_str(s.trim()) {
            return uuid.as_u128();
        }
    }
    let hi = xxh3_64(raw) as u128;
    let lo = xxh3_64(&raw[..raw.len().saturating_sub(1)]) as u128;
    (hi << 64) | lo
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_new_uuidv7_and_rejects_duplicate() {
        let filter = RotatingIdempotencyFilter::new(10_000, 0.001, Duration::from_secs(300));
        let key = Uuid::now_v7().to_string();

        assert!(filter.check_and_insert(key.as_bytes()));
        assert!(!filter.check_and_insert(key.as_bytes()));
    }

    #[test]
    fn rotation_retains_one_window_then_evicts() {
        let filter = RotatingIdempotencyFilter::new(10_000, 0.001, Duration::from_secs(300));
        let key = Uuid::now_v7().to_string();

        assert!(filter.check_and_insert(key.as_bytes()));
        // After 1st rotation, key moves to secondary -> still detected as duplicate
        filter.force_rotate();
        assert!(!filter.check_and_insert(key.as_bytes()));

        // After 2nd rotation, secondary is evicted -> key is accepted again
        filter.force_rotate();
        assert!(filter.check_and_insert(key.as_bytes()));
    }

    #[test]
    fn hydrate_hash_blocks_replayed_duplicate_after_restart() {
        let key = b"client-retry-key-42";
        let hash = RotatingIdempotencyFilter::hash_key(key);

        let restarted_filter = RotatingIdempotencyFilter::new(10_000, 0.001, Duration::from_secs(300));
        restarted_filter.hydrate_hash(hash);

        assert!(!restarted_filter.check_and_insert(key));
        assert!(restarted_filter.check_and_insert(b"client-retry-key-43"));
    }
}
