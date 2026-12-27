//! Bounded negative RCS capability cache keyed by `xxh3_64(msisdn)`.
//!
//! Caches numbers known not to support RCS (e.g. `404`/`422 NoRcs`) for a
//! configurable TTL so subsequent sends skip the RBM round-trip and route
//! directly to SMS fallback. Invalidated immediately when a handset shows RCS
//! activity (`DELIVERED`, `READ`, or inbound `USER_MESSAGE`).

use std::sync::atomic::{AtomicU64, Ordering};

use dashmap::DashMap;
use xxhash_rust::xxh3::xxh3_64;

/// Default negative capability TTL: 24 hours.
pub const DEFAULT_NEG_CAP_TTL_MS: u64 = 24 * 60 * 60 * 1000;

/// Default upper bound on cached negative capability entries.
pub const DEFAULT_NEG_CAP_MAX_ENTRIES: usize = 500_000;

/// Lock-free bounded negative RCS capability cache.
pub struct NegativeCapabilityCache {
    entries: DashMap<u64, u64>,
    ttl_ms: u64,
    max_entries: usize,
    pub hits: AtomicU64,
    pub inserts: AtomicU64,
    pub invalidations: AtomicU64,
}

impl NegativeCapabilityCache {
    /// Creates a new negative capability cache.
    pub fn new(ttl_ms: u64, max_entries: usize) -> Self {
        Self {
            entries: DashMap::with_capacity(max_entries.min(4_096)),
            ttl_ms: ttl_ms.max(1),
            max_entries: max_entries.max(1),
            hits: AtomicU64::new(0),
            inserts: AtomicU64::new(0),
            invalidations: AtomicU64::new(0),
        }
    }

    /// Marks `msisdn` as unreachable on RCS until `now_ms + ttl_ms`.
    pub fn mark_no_rcs(&self, msisdn: &str, now_ms: u64) {
        if self.ttl_ms == 0 {
            return;
        }
        let key = xxh3_64(msisdn.as_bytes());
        let expires_at = now_ms.saturating_add(self.ttl_ms);

        if self.entries.contains_key(&key) {
            self.entries.insert(key, expires_at);
            return;
        }
        if self.entries.len() >= self.max_entries {
            // Best-effort prune of expired entries before declining new inserts.
            self.entries.retain(|_, exp| *exp > now_ms);
            if self.entries.len() >= self.max_entries {
                return;
            }
        }
        self.entries.insert(key, expires_at);
        self.inserts.fetch_add(1, Ordering::Relaxed);
    }

    /// Returns `true` if `msisdn` is currently cached as non-RCS, removing expired entries lazily.
    #[inline]
    pub fn is_known_no_rcs(&self, msisdn: &str, now_ms: u64) -> bool {
        let key = xxh3_64(msisdn.as_bytes());
        let Some(entry) = self.entries.get(&key) else {
            return false;
        };
        let expires_at = *entry.value();
        drop(entry);

        if now_ms < expires_at {
            self.hits.fetch_add(1, Ordering::Relaxed);
            true
        } else {
            self.entries.remove(&key);
            false
        }
    }

    /// Removes `msisdn` from the negative cache (e.g., on `DELIVERED`, `READ`, or `USER_MESSAGE`).
    #[inline]
    pub fn invalidate(&self, msisdn: &str) -> bool {
        let key = xxh3_64(msisdn.as_bytes());
        let removed = self.entries.remove(&key).is_some();
        if removed {
            self.invalidations.fetch_add(1, Ordering::Relaxed);
        }
        removed
    }

    /// Returns the approximate number of entries currently stored.
    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no entries are stored.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl Default for NegativeCapabilityCache {
    fn default() -> Self {
        Self::new(DEFAULT_NEG_CAP_TTL_MS, DEFAULT_NEG_CAP_MAX_ENTRIES)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caches_expires_invalidates_and_bounds_entries() {
        let cache = NegativeCapabilityCache::new(1_000, 2);
        assert!(!cache.is_known_no_rcs("+5511999990001", 100));

        cache.mark_no_rcs("+5511999990001", 100);
        assert!(cache.is_known_no_rcs("+5511999990001", 500));
        assert_eq!(cache.hits.load(Ordering::Relaxed), 1);

        // Expires cleanly at/after TTL
        assert!(!cache.is_known_no_rcs("+5511999990001", 1_100));
        assert!(cache.is_empty());

        // Respects max_entries bound
        cache.mark_no_rcs("+5511999990002", 100);
        cache.mark_no_rcs("+5511999990003", 100);
        cache.mark_no_rcs("+5511999990004", 100);
        assert_eq!(cache.len(), 2);
        assert!(!cache.is_known_no_rcs("+5511999990004", 200));

        // Explicit invalidation (e.g. USER_MESSAGE received)
        assert!(cache.invalidate("+5511999990002"));
        assert!(!cache.is_known_no_rcs("+5511999990002", 200));
        assert_eq!(cache.invalidations.load(Ordering::Relaxed), 1);
    }
}
