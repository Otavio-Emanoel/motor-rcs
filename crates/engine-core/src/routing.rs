//! Zero-copy MSISDN extraction and Shared-Nothing xxHash3 routing.

use xxhash_rust::xxh3::xxh3_64;

/// Computes deterministic worker shard for an MSISDN using `xxhash-rust` (XXH3).
#[inline]
pub fn worker_id_for_msisdn(msisdn: &[u8], num_workers: usize) -> usize {
    debug_assert!(num_workers > 0);
    (xxh3_64(msisdn) as usize) % num_workers
}

/// Zero-allocation byte scanner that extracts the `"msisdn"` string value
/// from a JSON payload without allocating a `serde_json::Value`.
#[inline]
pub fn extract_msisdn(payload: &[u8]) -> Option<&[u8]> {
    const KEY: &[u8] = b"\"msisdn\"";
    let key_pos = payload.windows(KEY.len()).position(|w| w == KEY)?;
    let mut i = key_pos + KEY.len();

    // Skip whitespace and colon
    while i < payload.len() && (payload[i] == b' ' || payload[i] == b'\t' || payload[i] == b'\n' || payload[i] == b'\r') {
        i += 1;
    }
    if i >= payload.len() || payload[i] != b':' {
        return None;
    }
    i += 1;
    while i < payload.len() && (payload[i] == b' ' || payload[i] == b'\t' || payload[i] == b'\n' || payload[i] == b'\r') {
        i += 1;
    }
    if i >= payload.len() || payload[i] != b'"' {
        return None;
    }
    i += 1;
    let start = i;
    while i < payload.len() && payload[i] != b'"' {
        i += 1;
    }
    if i >= payload.len() || i == start {
        return None;
    }
    Some(&payload[start..i])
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
    fn routing_is_deterministic() {
        let msisdn = b"+5511999990001";
        let w1 = worker_id_for_msisdn(msisdn, 4);
        let w2 = worker_id_for_msisdn(msisdn, 4);
        assert_eq!(w1, w2);
        assert!(w1 < 4);
    }
}
