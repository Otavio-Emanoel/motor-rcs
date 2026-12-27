//! Strictly bounded, fixed-memory sharded 4-way set-associative `u128` rotating
//! idempotency table with single-pass `xxh3_128` hashing and O(1) RAII rollback.
//!
//! Each 4-way bucket (`[u128; 4]`) occupies exactly 64 bytes (one CPU cache line).
//! Total memory is allocated once at startup and NEVER grows under unbounded traffic.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use uuid::Uuid;
use xxhash_rust::xxh3::xxh3_128;

const NUM_SHARDS: usize = 16;
const WAYS: usize = 4;

/// 64-byte cache-line aligned 4-way associative bucket holding 4 `u128` fingerprints.
/// `0` denotes an empty slot (hashes of `0` are remapped to `1`).
#[repr(align(64))]
#[derive(Clone, Copy)]
struct Bucket {
    slots: [u128; WAYS],
}

impl Bucket {
    const fn empty() -> Self {
        Self { slots: [0; WAYS] }
    }

    #[inline]
    fn contains(&self, key: u128) -> bool {
        self.slots[0] == key
            || self.slots[1] == key
            || self.slots[2] == key
            || self.slots[3] == key
    }

    #[inline]
    fn insert(&mut self, key: u128, evict_idx: usize) {
        for slot in &mut self.slots {
            if *slot == 0 || *slot == key {
                *slot = key;
                return;
            }
        }
        self.slots[evict_idx & (WAYS - 1)] = key;
    }

    #[inline]
    fn remove(&mut self, key: u128) -> bool {
        for slot in &mut self.slots {
            if *slot == key {
                *slot = 0;
                return true;
            }
        }
        false
    }
}

struct AssociativeWindow {
    buckets: Box<[Bucket]>,
    mask: usize,
    evict_cursor: usize,
}

impl AssociativeWindow {
    fn new(num_buckets: usize) -> Self {
        let cap = num_buckets.max(16).next_power_of_two();
        Self {
            buckets: vec![Bucket::empty(); cap].into_boxed_slice(),
            mask: cap - 1,
            evict_cursor: 0,
        }
    }

    #[inline]
    fn bucket_idx(&self, key: u128) -> usize {
        // Use upper mixed bits so shard bits (low 4 bits) are independent of bucket index.
        ((key >> 4) as usize) & self.mask
    }

    #[inline]
    fn contains(&self, key: u128) -> bool {
        self.buckets[self.bucket_idx(key)].contains(key)
    }

    #[inline]
    fn insert(&mut self, key: u128) {
        let idx = self.bucket_idx(key);
        let evict = self.evict_cursor;
        self.evict_cursor = self.evict_cursor.wrapping_add(1);
        self.buckets[idx].insert(key, evict);
    }

    #[inline]
    fn remove(&mut self, key: u128) -> bool {
        let idx = self.bucket_idx(key);
        self.buckets[idx].remove(key)
    }

    #[inline]
    fn clear(&mut self) {
        self.buckets.fill(Bucket::empty());
    }
}

struct IdempotencyShard {
    primary: AssociativeWindow,
    secondary: AssociativeWindow,
    last_rotated: Instant,
    rotation_interval: Duration,
    ops_since_clock: u32,
}

impl IdempotencyShard {
    fn new(buckets_per_shard: usize, rotation_interval: Duration) -> Self {
        Self {
            primary: AssociativeWindow::new(buckets_per_shard),
            secondary: AssociativeWindow::new(buckets_per_shard),
            last_rotated: Instant::now(),
            rotation_interval,
            ops_since_clock: 0,
        }
    }

    #[inline]
    fn maybe_rotate(&mut self) {
        self.ops_since_clock = self.ops_since_clock.wrapping_add(1);
        if (self.ops_since_clock & 63) == 0 && self.last_rotated.elapsed() >= self.rotation_interval
        {
            self.rotate();
        }
    }

    fn rotate(&mut self) {
        // Zero secondary in-place and swap (zero heap allocation on rotation).
        self.secondary.clear();
        std::mem::swap(&mut self.primary, &mut self.secondary);
        self.last_rotated = Instant::now();
    }

    #[inline]
    fn check_and_insert(&mut self, key: u128) -> bool {
        self.maybe_rotate();
        if self.primary.contains(key) || self.secondary.contains(key) {
            return false;
        }
        self.primary.insert(key);
        true
    }

    #[inline]
    fn remove(&mut self, key: u128) -> bool {
        let a = self.primary.remove(key);
        let b = self.secondary.remove(key);
        a || b
    }
}

/// RAII guard that rolls back a reserved idempotency fingerprint on drop unless `.commit()` is called.
pub struct IdempotencyGuard<'a> {
    filter: &'a RotatingIdempotencyFilter,
    key_u128: u128,
    committed: bool,
}

impl<'a> IdempotencyGuard<'a> {
    /// Returns the reserved `u128` hash (suitable for WAL V2 persistence).
    #[inline]
    pub fn hash(&self) -> u128 {
        self.key_u128
    }

    /// Commits the reservation so it stays deduplicated across the rotation window.
    #[inline]
    pub fn commit(mut self) {
        self.committed = true;
    }
}

impl Drop for IdempotencyGuard<'_> {
    fn drop(&mut self) {
        if !self.committed {
            self.filter.remove_hash(self.key_u128);
        }
    }
}

/// Fixed-memory sharded rotating 4-way associative `u128` idempotency filter.
///
/// For `expected_items_total = 500_000`, total allocated RAM is strictly fixed at ~16 MiB
/// (primary + secondary combined) and never grows even under millions of unique keys.
pub struct RotatingIdempotencyFilter {
    shards: Vec<Mutex<IdempotencyShard>>,
}

impl RotatingIdempotencyFilter {
    /// Creates a new fixed-budget sharded rotating idempotency filter.
    /// `_false_pos_rate` is retained for signature compatibility; 128-bit fingerprints provide ~2^-128 collision resistance.
    pub fn new(
        expected_items_total: usize,
        _false_pos_rate: f64,
        rotation_interval: Duration,
    ) -> Self {
        // Hard cap total table memory at <= 16 MiB (1M u128 slots across primary + secondary).
        let capped_items = expected_items_total.clamp(1_024, 524_288);
        let per_shard_items = (capped_items / NUM_SHARDS).max(64);
        let buckets_per_shard = (per_shard_items / WAYS).max(16).next_power_of_two();
        let mut shards = Vec::with_capacity(NUM_SHARDS);
        for _ in 0..NUM_SHARDS {
            shards.push(Mutex::new(IdempotencyShard::new(
                buckets_per_shard,
                rotation_interval,
            )));
        }
        Self { shards }
    }

    /// Parses `Idempotency-Key` bytes (UUID preferred, else single-pass `xxh3_128`)
    /// and returns `true` if the key is new, or `false` if it is a duplicate.
    #[inline]
    pub fn check_and_insert(&self, raw_key: &[u8]) -> bool {
        let key_u128 = parse_key_u128(raw_key);
        self.check_and_insert_hash(key_u128)
    }

    /// Checks and inserts a pre-computed `u128` key hash.
    #[inline]
    pub fn check_and_insert_hash(&self, raw_hash: u128) -> bool {
        let key_u128 = sanitize_nonzero(raw_hash);
        let shard_idx = (key_u128 as usize) & (NUM_SHARDS - 1);
        let mut shard = self.shards[shard_idx].lock().unwrap();
        shard.check_and_insert(key_u128)
    }

    /// Reserves `key_u128` returning an RAII [`IdempotencyGuard`] that automatically removes
    /// the key on drop unless `.commit()` is called (prevents `409` poisoning on `503`/`500`).
    #[inline]
    pub fn reserve_hash(&self, raw_hash: u128) -> Option<IdempotencyGuard<'_>> {
        let key_u128 = sanitize_nonzero(raw_hash);
        if self.check_and_insert_hash(key_u128) {
            Some(IdempotencyGuard {
                filter: self,
                key_u128,
                committed: false,
            })
        } else {
            None
        }
    }

    /// Removes a previously inserted key hash in O(1) (used on pre-WAL rejection rollback).
    #[inline]
    pub fn remove_hash(&self, raw_hash: u128) -> bool {
        let key_u128 = sanitize_nonzero(raw_hash);
        let shard_idx = (key_u128 as usize) & (NUM_SHARDS - 1);
        let mut shard = self.shards[shard_idx].lock().unwrap();
        shard.remove(key_u128)
    }

    /// Computes the deterministic `u128` hash stored in the WAL for `Idempotency-Key`.
    #[inline]
    pub fn hash_key(raw_key: &[u8]) -> u128 {
        parse_key_u128(raw_key)
    }

    /// Hydrates a previously persisted `Idempotency-Key` hash into the primary window
    /// on boot (e.g. during `--wal-replay`) so recent retries remain deduplicated.
    #[inline]
    pub fn hydrate_hash(&self, raw_hash: u128) {
        let key_u128 = sanitize_nonzero(raw_hash);
        let shard_idx = (key_u128 as usize) & (NUM_SHARDS - 1);
        let mut shard = self.shards[shard_idx].lock().unwrap();
        shard.primary.insert(key_u128);
    }

    /// Forces rotation on all shards (useful for deterministic testing).
    pub fn force_rotate(&self) {
        for shard in &self.shards {
            shard.lock().unwrap().rotate();
        }
    }
}

#[inline]
fn sanitize_nonzero(v: u128) -> u128 {
    if v == 0 {
        1
    } else {
        v
    }
}

#[inline]
fn parse_key_u128(raw: &[u8]) -> u128 {
    if raw.len() >= 32 && raw.len() <= 40 {
        if let Ok(s) = std::str::from_utf8(raw) {
            if let Ok(uuid) = Uuid::parse_str(s.trim()) {
                return sanitize_nonzero(uuid.as_u128());
            }
        }
    }
    sanitize_nonzero(xxh3_128(raw))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_is_exact_64_byte_cache_line() {
        assert_eq!(std::mem::size_of::<Bucket>(), 64);
        assert_eq!(std::mem::align_of::<Bucket>(), 64);
    }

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
        filter.force_rotate();
        assert!(!filter.check_and_insert(key.as_bytes()));

        filter.force_rotate();
        assert!(filter.check_and_insert(key.as_bytes()));
    }

    #[test]
    fn hydrate_hash_blocks_replayed_duplicate_after_restart() {
        let key = b"client-retry-key-42";
        let hash = RotatingIdempotencyFilter::hash_key(key);

        let restarted_filter =
            RotatingIdempotencyFilter::new(10_000, 0.001, Duration::from_secs(300));
        restarted_filter.hydrate_hash(hash);

        assert!(!restarted_filter.check_and_insert(key));
        assert!(restarted_filter.check_and_insert(b"client-retry-key-43"));
    }

    #[test]
    fn guard_rolls_back_on_drop_and_persists_on_commit() {
        let filter = RotatingIdempotencyFilter::new(10_000, 0.001, Duration::from_secs(300));
        let h = RotatingIdempotencyFilter::hash_key(b"retry-after-503");

        {
            let guard = filter.reserve_hash(h).expect("initial reserve succeeds");
            assert!(filter.reserve_hash(h).is_none());
            drop(guard); // simulates 503/500 failure -> rollback
        }

        // Retry with same key must now succeed cleanly
        let guard2 = filter
            .reserve_hash(h)
            .expect("retry after rollback must succeed");
        guard2.commit();
        assert!(filter.reserve_hash(h).is_none());
    }
}
