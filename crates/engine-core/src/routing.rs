//! Zero-copy SIMD-accelerated MSISDN extraction, Lemire fast-range sharding,
//! and zero-overhead `IdentityHasher` / `FxHashMap` aliases for hot-path maps.

use std::collections::HashMap;
use std::hash::{BuildHasher, Hasher};

use memchr::memmem;
pub use rustc_hash::{FxBuildHasher, FxHashMap};
use xxhash_rust::xxh3::xxh3_64;

/// Single-instruction identity hasher for maps keyed by pre-hashed `xxh3_64` `u64` values,
/// eliminating redundant SipHash 1-3 re-hashing on hot-path lookups.
#[derive(Default, Clone, Copy)]
pub struct IdentityHasher(u64);

impl Hasher for IdentityHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        self.0 = xxh3_64(bytes);
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.0 = i;
    }

    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.0 = i as u64;
    }
}

/// Zero-sized [`BuildHasher`] producing [`IdentityHasher`].
#[derive(Default, Clone, Copy, Debug)]
pub struct IdentityBuildHasher;

impl BuildHasher for IdentityBuildHasher {
    type Hasher = IdentityHasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        IdentityHasher(0)
    }
}

/// Fast `HashMap` keyed by pre-hashed `u64` values (zero SipHash overhead).
pub type U64Map<V> = HashMap<u64, V, IdentityBuildHasher>;

/// Maps a 64-bit uniform hash to `0..num_workers` using Lemire's fast-range multiply-shift
/// (1 single `mul` instruction instead of a ~35-cycle 64-bit integer division).
#[inline]
pub fn worker_id_for_hash(hash: u64, num_workers: usize) -> usize {
    debug_assert!(num_workers > 0);
    (((hash as u128).wrapping_mul(num_workers as u128)) >> 64) as usize
}

/// Computes deterministic worker shard for an MSISDN using `xxhash-rust` (XXH3) + Lemire fast-range.
#[inline]
pub fn worker_id_for_msisdn(msisdn: &[u8], num_workers: usize) -> usize {
    worker_id_for_hash(xxh3_64(msisdn), num_workers)
}

/// Zero-allocation SIMD byte scanner that extracts the `"msisdn"` string value
/// from a JSON payload without allocating a `serde_json::Value`.
#[inline]
pub fn extract_msisdn(payload: &[u8]) -> Option<&[u8]> {
    const KEY: &[u8] = br#""msisdn""#;
    let key_pos = memmem::find(payload, KEY)?;
    let mut i = key_pos + KEY.len();

    // Skip whitespace and colon
    while i < payload.len() && matches!(payload[i], b' ' | b'\t' | b'\n' | b'\r') {
        i += 1;
    }
    if i >= payload.len() || payload[i] != b':' {
        return None;
    }
    i += 1;
    while i < payload.len() && matches!(payload[i], b' ' | b'\t' | b'\n' | b'\r') {
        i += 1;
    }
    if i >= payload.len() || payload[i] != b'"' {
        return None;
    }
    let start = i + 1;
    let end_rel = memchr::memchr(b'"', &payload[start..])?;
    if end_rel == 0 {
        return None;
    }
    Some(&payload[start..start + end_rel])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_msisdn_without_allocation() {
        let json = br#"{"id":"123","msisdn":"+5511999990001","text":"hi"}"#;
        assert_eq!(extract_msisdn(json), Some(b"+5511999990001".as_slice()));

        let spaced = br#"{ "msisdn" : "+5511988887777" , "body": "ok" }"#;
        assert_eq!(extract_msisdn(spaced), Some(b"+5511988887777".as_slice()));

        let missing = br#"{"text":"no msisdn"}"#;
        assert_eq!(extract_msisdn(missing), None);
    }

    #[test]
    fn routing_is_deterministic_and_identity_hasher_preserves_u64() {
        let msisdn = b"+5511999990001";
        let h = xxh3_64(msisdn);
        let w1 = worker_id_for_msisdn(msisdn, 4);
        let w2 = worker_id_for_hash(h, 4);
        assert_eq!(w1, w2);
        assert!(w1 < 4);

        let mut map: U64Map<&str> = U64Map::default();
        map.insert(h, "ok");
        assert_eq!(map.get(&h), Some(&"ok"));
    }
}
