//! Brazilian MSISDN normalization, dial number formatting, opt-out keyword detection,
//! and concurrent opt-out registry.

use std::time::{SystemTime, UNIX_EPOCH};

use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use xxhash_rust::xxh3::xxh3_64;

use crate::routing::FxBuildHasher;

/// Opt-out audit record stored in [`OptOutRegistry`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OptOutRecord {
    #[serde(default = "default_optout_account")]
    pub account_id: String,
    pub msisdn: String,
    pub reason: String,
    pub created_at_ms: u64,
}

fn default_optout_account() -> String {
    "default".to_string()
}

/// Concurrent in-memory registry of opted-out MSISDNs scoped by `(account_hash, msisdn_hash)`
/// with a global `"*"` wildcard scope for carrier/keyword auto-opt-outs.
#[derive(Debug)]
pub struct OptOutRegistry {
    records: DashMap<(u64, u64), OptOutRecord, FxBuildHasher>,
}

const GLOBAL_OPTOUT_SCOPE: &str = "*";

impl Default for OptOutRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl OptOutRegistry {
    /// Creates an empty opt-out registry.
    pub fn new() -> Self {
        Self {
            records: DashMap::with_hasher(FxBuildHasher),
        }
    }

    /// Returns `true` if no MSISDNs are currently opted out.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Returns the number of opted-out records.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Returns `true` if `msisdn` is opted out globally or for `"default"`.
    pub fn is_opted_out(&self, msisdn: &str) -> bool {
        self.is_opted_out_for("default", msisdn)
    }

    /// Returns `true` if `msisdn` is opted out for `account_id` or in the global wildcard scope.
    pub fn is_opted_out_for(&self, account_id: &str, msisdn: &str) -> bool {
        let (msisdn_key, _) = registry_key(msisdn);
        let acct_key = xxh3_64(account_id.as_bytes());
        let global_key = xxh3_64(GLOBAL_OPTOUT_SCOPE.as_bytes());
        self.records.contains_key(&(acct_key, msisdn_key))
            || self.records.contains_key(&(global_key, msisdn_key))
    }

    /// Records a global/carrier opt-out for `msisdn` (e.g. inbound keyword or unsubscribe webhook).
    pub fn opt_out(&self, msisdn: &str, reason: &str) {
        self.opt_out_for(GLOBAL_OPTOUT_SCOPE, msisdn, reason);
    }

    /// Records a tenant-scoped opt-out for `(account_id, msisdn)`.
    pub fn opt_out_for(&self, account_id: &str, msisdn: &str, reason: &str) {
        let (msisdn_key, normalized) = registry_key(msisdn);
        let acct_key = xxh3_64(account_id.as_bytes());
        let created_at_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        self.records.insert(
            (acct_key, msisdn_key),
            OptOutRecord {
                account_id: account_id.to_string(),
                msisdn: normalized,
                reason: reason.to_string(),
                created_at_ms,
            },
        );
    }

    /// Removes an opt-out for `msisdn` in global/default scope, returning `true` if removed.
    pub fn opt_in(&self, msisdn: &str) -> bool {
        let a = self.opt_in_for(GLOBAL_OPTOUT_SCOPE, msisdn);
        let b = self.opt_in_for("default", msisdn);
        a || b
    }

    /// Removes a tenant-scoped opt-out for `(account_id, msisdn)`.
    pub fn opt_in_for(&self, account_id: &str, msisdn: &str) -> bool {
        let (msisdn_key, _) = registry_key(msisdn);
        let acct_key = xxh3_64(account_id.as_bytes());
        self.records.remove(&(acct_key, msisdn_key)).is_some()
    }

    /// Returns a snapshot of all current opt-out records.
    pub fn list(&self) -> Vec<OptOutRecord> {
        self.records
            .iter()
            .map(|entry| entry.value().clone())
            .collect()
    }

    /// Returns only opt-out records belonging to `account_id` (plus global carrier opt-outs).
    pub fn list_for(&self, account_id: &str) -> Vec<OptOutRecord> {
        self.records
            .iter()
            .filter(|entry| {
                entry.value().account_id == account_id
                    || entry.value().account_id == GLOBAL_OPTOUT_SCOPE
            })
            .map(|entry| entry.value().clone())
            .collect()
    }
}

fn registry_key(msisdn: &str) -> (u64, String) {
    if let Some(norm) = normalize_msisdn_br(msisdn) {
        (xxh3_64(norm.as_bytes()), norm)
    } else {
        let trimmed = msisdn.trim();
        (xxh3_64(trimmed.as_bytes()), trimmed.to_string())
    }
}

fn digits_only(raw: &str) -> String {
    raw.chars().filter(|c| c.is_ascii_digit()).collect()
}

/// Zero-allocation fast check for already-normalized E.164 MSISDNs (`+<7..=15 ASCII digits>`),
/// ensuring Brazilian `+55` 12-digit legacy mobile numbers still take the normalization path.
#[inline]
pub fn is_already_e164_normalized(raw: &[u8]) -> bool {
    let len = raw.len();
    if !(8..=16).contains(&len) || raw[0] != b'+' {
        return false;
    }
    if !raw[1..].iter().all(|b| b.is_ascii_digit()) {
        return false;
    }
    // 12-digit +55<DDD><6-9xxxxxxx> needs 9th-digit insertion.
    if len == 13
        && raw[1] == b'5'
        && raw[2] == b'5'
        && (b'6'..=b'9').contains(&raw[5])
    {
        return false;
    }
    true
}

/// Normalizes an MSISDN to E.164 format (`+<digits>`, max 15 digits per ITU-T E.164).
///
/// - Preserves explicit foreign international prefixes (`+<cc>...` or `00<cc>...`) without prepending `+55`.
/// - Strips formatting characters and leading `00` IDD prefixes.
/// - Prepends country code `55` for unprefixed 10- and 11-digit Brazilian numbers.
/// - Inserts the mandatory 9th digit (`9`) for Brazilian mobile numbers lacking it
///   (both 10-digit local `<DDD><6-9xxxxxxx>` and 12-digit `55<DDD><6-9xxxxxxx>`).
/// - Rejects numbers shorter than minimum length or exceeding 15 E.164 digits.
pub fn normalize_msisdn_br(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let has_plus = trimmed.starts_with('+');
    let mut digits = digits_only(trimmed);
    let mut explicit_intl = has_plus;
    if !has_plus && digits.starts_with("00") && digits.len() >= 9 {
        digits.drain(..2);
        explicit_intl = true;
    }

    if digits.len() > 15 {
        return None;
    }

    if explicit_intl {
        if digits.len() < 7 {
            return None;
        }
        if digits.starts_with("55") && digits.len() == 12 {
            let first_local = digits.as_bytes()[4];
            if (b'6'..=b'9').contains(&first_local) {
                return Some(format!("+55{}9{}", &digits[2..4], &digits[4..]));
            }
        }
        return Some(format!("+{digits}"));
    }

    if digits.len() < 10 {
        return None;
    }

    match digits.len() {
        10 => {
            let first_local = digits.as_bytes()[2];
            if (b'6'..=b'9').contains(&first_local) {
                Some(format!("+55{}9{}", &digits[..2], &digits[2..]))
            } else {
                Some(format!("+55{digits}"))
            }
        }
        11 => Some(format!("+55{digits}")),
        12 if digits.starts_with("55") && (b'6'..=b'9').contains(&digits.as_bytes()[4]) => {
            Some(format!("+55{}9{}", &digits[2..4], &digits[4..]))
        }
        _ => Some(format!("+{digits}")),
    }
}

/// Normalizes a phone number for an RBM dial action.
///
/// - Preserves Brazilian toll-free numbers (`0800...`, `550800...`, `55800...`)
///   as `0800<digits>` without a `+55` prefix.
/// - Formats E.164 inputs (leading `+` or `55` country code with >= 12 digits, avoiding
///   collision with Rio Grande do Sul DDD `55` local 10/11-digit numbers) with `+`.
/// - Falls back to stripped ASCII digits otherwise.
pub fn normalize_dial_phone(raw: &str) -> String {
    let trimmed = raw.trim();
    let has_plus = trimmed.starts_with('+');
    let digits = digits_only(trimmed);
    if digits.is_empty() {
        return String::new();
    }

    if let Some(rest) = digits.strip_prefix("550800") {
        return format!("0800{rest}");
    }
    if let Some(rest) = digits.strip_prefix("55800") {
        return format!("0800{rest}");
    }
    if digits.starts_with("0800") {
        return digits;
    }

    if has_plus || (digits.starts_with("55") && digits.len() >= 12) {
        format!("+{digits}")
    } else {
        digits
    }
}

/// Returns `true` when `label` is empty/whitespace or duplicates `phone`.
///
/// Human-readable labels containing letters (e.g. `"Fale conosco"`) return `false`
/// so callers preserve them, while blank or raw phone labels are normalized.
pub fn is_phone_label(label: &str, phone: &str) -> bool {
    let trimmed = label.trim();
    if trimmed.is_empty() {
        return true;
    }
    if trimmed.chars().any(|c| c.is_alphabetic()) {
        return false;
    }

    let label_digits = digits_only(trimmed);
    if label_digits.is_empty() {
        return false;
    }

    let phone_digits = digits_only(phone);
    if !phone_digits.is_empty() && label_digits == phone_digits {
        return true;
    }

    let label_norm = normalize_dial_phone(trimmed);
    let phone_norm = normalize_dial_phone(phone);
    !phone_norm.is_empty() && label_norm == phone_norm
}

/// Returns `true` if `text` (trimmed, case-insensitive) matches a standard opt-out keyword.
pub fn is_optout_keyword(text: &str) -> bool {
    let trimmed = text.trim();
    trimmed.eq_ignore_ascii_case("pare")
        || trimmed.eq_ignore_ascii_case("stop")
        || trimmed.eq_ignore_ascii_case("sair")
        || trimmed.eq_ignore_ascii_case("cancelar")
        || trimmed.eq_ignore_ascii_case("descadastrar")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_msisdn_br_adds_country_and_ninth_digit() {
        assert_eq!(
            normalize_msisdn_br("(11) 8888-7777"),
            Some("+5511988887777".to_string())
        );
        assert_eq!(
            normalize_msisdn_br("11 6123-4567"),
            Some("+5511961234567".to_string())
        );
        assert_eq!(
            normalize_msisdn_br("11 99999-8888"),
            Some("+5511999998888".to_string())
        );
    }

    #[test]
    fn normalize_msisdn_br_preserves_landline_and_full_e164() {
        assert_eq!(
            normalize_msisdn_br("11 3333-4444"),
            Some("+551133334444".to_string())
        );
        assert_eq!(
            normalize_msisdn_br("+55 (11) 99999-8888"),
            Some("+5511999998888".to_string())
        );
        assert_eq!(
            normalize_msisdn_br("5511999998888"),
            Some("+5511999998888".to_string())
        );
    }

    #[test]
    fn normalize_msisdn_br_rejects_short_and_empty() {
        assert_eq!(normalize_msisdn_br(""), None);
        assert_eq!(normalize_msisdn_br("   "), None);
        assert_eq!(normalize_msisdn_br("99999-8888"), None);
        assert_eq!(normalize_msisdn_br("abc"), None);
    }

    #[test]
    fn normalize_dial_phone_toll_free_and_e164() {
        assert_eq!(normalize_dial_phone("0800 123 4567"), "08001234567");
        assert_eq!(normalize_dial_phone("+55 0800 123 4567"), "08001234567");
        assert_eq!(normalize_dial_phone("558001234567"), "08001234567");
        assert_eq!(normalize_dial_phone("+558001234567"), "08001234567");
        assert_eq!(normalize_dial_phone("+55 (11) 99999-8888"), "+5511999998888");
        assert_eq!(normalize_dial_phone("5511999998888"), "+5511999998888");
        assert_eq!(normalize_dial_phone("+1 415 555 0100"), "+14155550100");
        assert_eq!(normalize_dial_phone("4004-1234"), "40041234");
        assert_eq!(normalize_dial_phone(""), "");
    }

    #[test]
    fn is_phone_label_preserves_human_text_and_detects_duplicates() {
        assert!(is_phone_label("", "+5511999998888"));
        assert!(is_phone_label("   ", "08001234567"));
        assert!(is_phone_label("+55 (11) 99999-8888", "5511999998888"));
        assert!(is_phone_label("0800-123-4567", "+558001234567"));
        assert!(!is_phone_label("Fale conosco", "08001234567"));
        assert!(!is_phone_label("Ligue 0800 123 4567", "08001234567"));
        assert!(!is_phone_label("4004-1234", "+5511999998888"));
    }

    #[test]
    fn optout_registry_lifecycle() {
        let reg = OptOutRegistry::new();
        assert!(reg.is_empty());
        assert_eq!(reg.len(), 0);

        reg.opt_out("(11) 8888-7777", "keyword:pare");
        assert!(!reg.is_empty());
        assert_eq!(reg.len(), 1);
        assert!(reg.is_opted_out("+5511988887777"));
        assert!(reg.is_opted_out("5511988887777"));
        assert!(!reg.is_opted_out("+5511999990000"));

        let list = reg.list();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].msisdn, "+5511988887777");
        assert_eq!(list[0].reason, "keyword:pare");
        assert!(list[0].created_at_ms > 0);

        // Fallback key for unnormalizable input
        reg.opt_out("12345", "manual");
        assert!(reg.is_opted_out(" 12345 "));
        assert_eq!(reg.len(), 2);

        assert!(reg.opt_in("11 8888-7777"));
        assert!(!reg.is_opted_out("+5511988887777"));
        assert!(!reg.opt_in("+5511988887777"));
        assert_eq!(reg.len(), 1);
    }

    #[test]
    fn optout_keywords_case_insensitive_trimmed() {
        for kw in [
            "pare",
            "PARE",
            "  Stop  ",
            "sair",
            "Cancelar",
            "DESCADASTRAR",
        ] {
            assert!(is_optout_keyword(kw), "expected opt-out match for {kw:?}");
        }
        assert!(!is_optout_keyword("pare agora"));
        assert!(!is_optout_keyword("oi"));
        assert!(!is_optout_keyword(""));
    }

    #[test]
    fn normalize_msisdn_handles_foreign_e164_idd_12digit_br_and_e164_cap() {
        // Explicit foreign E.164 preserved without +55
        assert_eq!(
            normalize_msisdn_br("+1 (415) 555-0100"),
            Some("+14155550100".to_string())
        );
        assert_eq!(
            normalize_msisdn_br("+44 7911 123456"),
            Some("+447911123456".to_string())
        );
        // Leading 00 IDD stripped
        assert_eq!(
            normalize_msisdn_br("0014155550100"),
            Some("+14155550100".to_string())
        );
        // 12-digit Brazilian mobile (55 + DDD + 8-digit starting with 6..=9) inserts 9th digit
        assert_eq!(
            normalize_msisdn_br("+551188887777"),
            Some("+5511988887777".to_string())
        );
        assert_eq!(
            normalize_msisdn_br("551188887777"),
            Some("+5511988887777".to_string())
        );
        // 12-digit Brazilian landline stays 12 digits
        assert_eq!(
            normalize_msisdn_br("+551133334444"),
            Some("+551133334444".to_string())
        );
        // Exceeding 15 E.164 digits rejected
        assert_eq!(normalize_msisdn_br("+1234567890123456"), None);
        // Rio Grande do Sul DDD 55 local number not misclassified as +55 country code in dial phone
        assert_eq!(normalize_dial_phone("(55) 99999-8888"), "55999998888");
        assert!(is_already_e164_normalized(b"+5511999990001"));
        assert!(is_already_e164_normalized(b"+14155550100"));
        assert!(!is_already_e164_normalized(b"+551188887777"));
        assert!(!is_already_e164_normalized(b"11999990001"));
    }
}
