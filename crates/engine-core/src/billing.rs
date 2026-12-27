//! Telecom RBM billing classification, post-window settlement ledger, and lock-free tracker.
//!
//! Billing is intentionally decoupled from the synchronous send path: messages are classified
//! and counted via atomic counters in [`BillingTracker`], and financial settlement runs
//! post-window (24h-48h) through [`settle_account`].

use std::sync::atomic::{AtomicU64, Ordering};

use dashmap::DashMap;
use serde::{Deserialize, Serialize};

/// Billable message category for telecom RBM accounting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BillingType {
    /// Short plain text outbound (1..=160 chars without suggestions) or inbound user message.
    Basic,
    /// Rich content (card, carousel, media), long text (>160 chars), or text with suggestions.
    Single,
    /// Conversational session charge.
    Session,
}

/// Account settlement regime.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BillingRegime {
    /// Debits account balance during post-window settlement.
    Prepaid,
    /// Billed after usage period without mutating prepaid balance.
    Postpaid,
    /// Settled by invoice without mutating prepaid balance.
    Invoiced,
}

/// Parses a billing regime string (case-insensitive), defaulting to [`BillingRegime::Prepaid`].
pub fn parse_regime(s: &str) -> BillingRegime {
    match s.trim().to_ascii_lowercase().as_str() {
        "postpaid" => BillingRegime::Postpaid,
        "invoiced" => BillingRegime::Invoiced,
        _ => BillingRegime::Prepaid,
    }
}

/// Settlement outcome status for a ledger entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LedgerStatus {
    /// Prepaid balance was zero; entire amount remains pending.
    Pending,
    /// Prepaid balance covered part of the amount and was drained to zero.
    Partial,
    /// Full amount was deducted from the prepaid balance.
    Charged,
    /// Unit price is zero; no charge required.
    Free,
    /// Unit price is missing/unconfigured; settlement skipped for this category.
    Skipped,
    /// Account regime is postpaid or invoiced; balance was not modified.
    Invoiced,
}

/// Returns `true` only for billable outbound delivery/engagement statuses.
///
/// Recognized billable statuses (case-insensitive): `SENT_RCS`, `DELIVERED_RCS`, `READ_RCS`,
/// and `CLICK`.
pub fn is_billable_outbound_status(status: &str) -> bool {
    matches!(
        status.trim().to_ascii_uppercase().as_str(),
        "SENT_RCS" | "DELIVERED_RCS" | "READ_RCS" | "CLICK"
    )
}

/// Classifies a message into [`BillingType::Basic`] or [`BillingType::Single`].
///
/// - Inbound messages are always [`BillingType::Basic`].
/// - Plain `"text"` messages (case-insensitive) with `1..=160` characters and no suggestions
///   are [`BillingType::Basic`].
/// - Everything else (cards, carousels, media, empty/long text, or text with suggestions)
///   is [`BillingType::Single`].
pub fn classify_message(
    is_inbound: bool,
    msg_type: &str,
    text_len: usize,
    has_suggestions: bool,
) -> BillingType {
    if is_inbound {
        return BillingType::Basic;
    }

    if msg_type.eq_ignore_ascii_case("text") && (1..=160).contains(&text_len) && !has_suggestions {
        BillingType::Basic
    } else {
        BillingType::Single
    }
}

/// Configured unit prices in cents per billing category.
///
/// A `None` price indicates the category has no configured tariff and will produce
/// [`LedgerStatus::Skipped`] during prepaid settlement.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitPrices {
    pub basic_cents: Option<i64>,
    pub single_cents: Option<i64>,
    pub session_cents: Option<i64>,
}

/// Aggregated message/session counts over a settlement window.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BillingCounts {
    pub basic: u64,
    pub single: u64,
    pub sessions: u64,
}

/// Output entry produced by [`settle_account`] for persistence in `billing_entries`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerEntry {
    pub account_id: String,
    pub billing_type: BillingType,
    pub regime: BillingRegime,
    pub quantity: u64,
    pub amount_cents: i64,
    pub charged_cents: i64,
    pub status: LedgerStatus,
}

/// Settles billable usage counts for an account after the delivery window closes (24h-48h).
///
/// Never debits synchronously on send.
/// - For [`BillingRegime::Invoiced`] and [`BillingRegime::Postpaid`], `balance_cents` is never
///   modified and each non-zero category emits [`LedgerStatus::Invoiced`].
/// - For [`BillingRegime::Prepaid`], each non-zero category transitions to:
///   - [`LedgerStatus::Skipped`] when unit price is `None` (or negative),
///   - [`LedgerStatus::Free`] when unit price is `0`,
///   - [`LedgerStatus::Charged`] when `*balance_cents >= amount_cents`,
///   - [`LedgerStatus::Partial`] when `0 < *balance_cents < amount_cents`,
///   - [`LedgerStatus::Pending`] when `*balance_cents <= 0`.
pub fn settle_account(
    account_id: &str,
    regime: BillingRegime,
    prices: &UnitPrices,
    balance_cents: &mut i64,
    counts: &BillingCounts,
) -> Vec<LedgerEntry> {
    let items = [
        (BillingType::Basic, counts.basic, prices.basic_cents),
        (BillingType::Single, counts.single, prices.single_cents),
        (BillingType::Session, counts.sessions, prices.session_cents),
    ];

    let mut entries = Vec::with_capacity(items.len());
    for (billing_type, quantity, unit_price) in items {
        if quantity == 0 {
            continue;
        }

        let qty_i64 = i64::try_from(quantity).unwrap_or(i64::MAX);

        let entry = match regime {
            BillingRegime::Invoiced | BillingRegime::Postpaid => {
                let amount_cents = unit_price
                    .filter(|&p| p > 0)
                    .map(|p| qty_i64.saturating_mul(p))
                    .unwrap_or(0);
                LedgerEntry {
                    account_id: account_id.to_owned(),
                    billing_type,
                    regime,
                    quantity,
                    amount_cents,
                    charged_cents: 0,
                    status: LedgerStatus::Invoiced,
                }
            }
            BillingRegime::Prepaid => match unit_price {
                None => LedgerEntry {
                    account_id: account_id.to_owned(),
                    billing_type,
                    regime,
                    quantity,
                    amount_cents: 0,
                    charged_cents: 0,
                    status: LedgerStatus::Skipped,
                },
                Some(p) if p < 0 => LedgerEntry {
                    account_id: account_id.to_owned(),
                    billing_type,
                    regime,
                    quantity,
                    amount_cents: 0,
                    charged_cents: 0,
                    status: LedgerStatus::Skipped,
                },
                Some(0) => LedgerEntry {
                    account_id: account_id.to_owned(),
                    billing_type,
                    regime,
                    quantity,
                    amount_cents: 0,
                    charged_cents: 0,
                    status: LedgerStatus::Free,
                },
                Some(p) => {
                    let amount_cents = qty_i64.saturating_mul(p);
                    let (charged_cents, status) = if *balance_cents >= amount_cents {
                        *balance_cents -= amount_cents;
                        (amount_cents, LedgerStatus::Charged)
                    } else if *balance_cents > 0 {
                        let partial = *balance_cents;
                        *balance_cents = 0;
                        (partial, LedgerStatus::Partial)
                    } else {
                        (0, LedgerStatus::Pending)
                    };
                    LedgerEntry {
                        account_id: account_id.to_owned(),
                        billing_type,
                        regime,
                        quantity,
                        amount_cents,
                        charged_cents,
                        status,
                    }
                }
            },
        };

        entries.push(entry);
    }

    entries
}

#[derive(Debug, Default)]
struct AccountBillingCounters {
    basic: AtomicU64,
    single: AtomicU64,
    sessions: AtomicU64,
    clicks: AtomicU64,
}

/// Lock-free atomic counters for global and per-tenant real-time billing summary telemetry.
#[derive(Debug, Default)]
pub struct BillingTracker {
    pub basic: AtomicU64,
    pub single: AtomicU64,
    pub sessions: AtomicU64,
    pub clicks: AtomicU64,
    by_account: DashMap<String, AccountBillingCounters>,
}

impl BillingTracker {
    /// Creates a new zero-initialized [`BillingTracker`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Increments the global basic message counter.
    #[inline]
    pub fn record_basic(&self) {
        self.basic.fetch_add(1, Ordering::Relaxed);
    }

    /// Increments the global single (rich/long/interactive) message counter.
    #[inline]
    pub fn record_single(&self) {
        self.single.fetch_add(1, Ordering::Relaxed);
    }

    /// Increments the global conversational session counter.
    #[inline]
    pub fn record_session(&self) {
        self.sessions.fetch_add(1, Ordering::Relaxed);
    }

    /// Increments the global suggestion/action click counter.
    #[inline]
    pub fn record_click(&self) {
        self.clicks.fetch_add(1, Ordering::Relaxed);
    }

    /// Increments both global and per-account counters for `bt`.
    #[inline]
    pub fn record_classified_for(&self, account_id: &str, bt: BillingType) {
        self.record_classified(bt);
        if let Some(entry) = self.by_account.get(account_id) {
            match bt {
                BillingType::Basic => entry.basic.fetch_add(1, Ordering::Relaxed),
                BillingType::Single => entry.single.fetch_add(1, Ordering::Relaxed),
                BillingType::Session => entry.sessions.fetch_add(1, Ordering::Relaxed),
            };
            return;
        }
        let entry = self
            .by_account
            .entry(account_id.to_string())
            .or_default();
        match bt {
            BillingType::Basic => entry.basic.fetch_add(1, Ordering::Relaxed),
            BillingType::Single => entry.single.fetch_add(1, Ordering::Relaxed),
            BillingType::Session => entry.sessions.fetch_add(1, Ordering::Relaxed),
        };
    }

    /// Increments both global and per-account click counters.
    #[inline]
    pub fn record_click_for(&self, account_id: &str) {
        self.record_click();
        if let Some(entry) = self.by_account.get(account_id) {
            entry.clicks.fetch_add(1, Ordering::Relaxed);
            return;
        }
        self.by_account
            .entry(account_id.to_string())
            .or_default()
            .clicks
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Increments the global counter matching `bt`.
    #[inline]
    pub fn record_classified(&self, bt: BillingType) {
        match bt {
            BillingType::Basic => self.record_basic(),
            BillingType::Single => self.record_single(),
            BillingType::Session => self.record_session(),
        }
    }

    /// Serializes a point-in-time snapshot as JSON suitable for `GET /v1/billing/summary`.
    pub fn snapshot_json(&self) -> String {
        let basic = self.basic.load(Ordering::Relaxed);
        let single = self.single.load(Ordering::Relaxed);
        let sessions = self.sessions.load(Ordering::Relaxed);
        let clicks = self.clicks.load(Ordering::Relaxed);
        serde_json::json!({
            "basic": basic,
            "single": single,
            "sessions": sessions,
            "clicks": clicks,
        })
        .to_string()
    }

    /// Serializes a tenant-scoped snapshot for authenticated `GET /v1/billing/summary` calls.
    pub fn snapshot_json_for(&self, account_id: &str) -> String {
        let (basic, single, sessions, clicks) = self
            .by_account
            .get(account_id)
            .map(|e| {
                (
                    e.basic.load(Ordering::Relaxed),
                    e.single.load(Ordering::Relaxed),
                    e.sessions.load(Ordering::Relaxed),
                    e.clicks.load(Ordering::Relaxed),
                )
            })
            .unwrap_or((0, 0, 0, 0));
        serde_json::json!({
            "account_id": account_id,
            "basic": basic,
            "single": single,
            "sessions": sessions,
            "clicks": clicks,
        })
        .to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_regime_handles_known_and_default_values() {
        assert_eq!(parse_regime("prepaid"), BillingRegime::Prepaid);
        assert_eq!(parse_regime("PREPAID"), BillingRegime::Prepaid);
        assert_eq!(parse_regime("postpaid"), BillingRegime::Postpaid);
        assert_eq!(parse_regime(" PostPaid "), BillingRegime::Postpaid);
        assert_eq!(parse_regime("invoiced"), BillingRegime::Invoiced);
        assert_eq!(parse_regime("INVOICED"), BillingRegime::Invoiced);
        assert_eq!(parse_regime("unknown"), BillingRegime::Prepaid);
        assert_eq!(parse_regime(""), BillingRegime::Prepaid);
    }

    #[test]
    fn billable_outbound_status_accepts_only_valid_statuses() {
        assert!(is_billable_outbound_status("SENT_RCS"));
        assert!(is_billable_outbound_status("DELIVERED_RCS"));
        assert!(is_billable_outbound_status("READ_RCS"));
        assert!(is_billable_outbound_status("CLICK"));
        assert!(is_billable_outbound_status("delivered_rcs"));
        assert!(is_billable_outbound_status(" click "));

        assert!(!is_billable_outbound_status("ACCEPTED"));
        assert!(!is_billable_outbound_status("FAILED"));
        assert!(!is_billable_outbound_status("EXPIRED"));
        assert!(!is_billable_outbound_status("FALLBACK_SMS"));
        assert!(!is_billable_outbound_status("DELIVERED_SMS"));
        assert!(!is_billable_outbound_status(""));
    }

    #[test]
    fn classify_message_rules() {
        // Inbound messages are always basic regardless of type/length/suggestions.
        assert_eq!(classify_message(true, "text", 0, false), BillingType::Basic);
        assert_eq!(classify_message(true, "card", 500, true), BillingType::Basic);

        // Outbound short plain text without suggestions -> Basic.
        assert_eq!(classify_message(false, "text", 1, false), BillingType::Basic);
        assert_eq!(classify_message(false, "TEXT", 160, false), BillingType::Basic);

        // Outbound edge cases -> Single.
        assert_eq!(classify_message(false, "text", 0, false), BillingType::Single);
        assert_eq!(classify_message(false, "text", 161, false), BillingType::Single);
        assert_eq!(classify_message(false, "text", 50, true), BillingType::Single);
        assert_eq!(classify_message(false, "card", 40, false), BillingType::Single);
        assert_eq!(classify_message(false, "carousel", 20, false), BillingType::Single);
        assert_eq!(classify_message(false, "media", 0, false), BillingType::Single);
    }

    #[test]
    fn invoiced_and_postpaid_never_modify_balance() {
        let prices = UnitPrices {
            basic_cents: Some(5),
            single_cents: Some(20),
            session_cents: Some(50),
        };
        let counts = BillingCounts {
            basic: 10,
            single: 3,
            sessions: 2,
        };

        for regime in [BillingRegime::Invoiced, BillingRegime::Postpaid] {
            let mut balance = 100;
            let entries = settle_account("acct-1", regime, &prices, &mut balance, &counts);
            assert_eq!(balance, 100, "balance must remain untouched for {regime:?}");
            assert_eq!(entries.len(), 3);
            assert!(entries.iter().all(|e| e.status == LedgerStatus::Invoiced));
            assert!(entries.iter().all(|e| e.charged_cents == 0));
            assert_eq!(entries[0].amount_cents, 50);
            assert_eq!(entries[1].amount_cents, 60);
            assert_eq!(entries[2].amount_cents, 100);
        }
    }

    #[test]
    fn prepaid_charged_partial_and_pending_transitions() {
        let prices = UnitPrices {
            basic_cents: Some(10),
            single_cents: Some(30),
            session_cents: Some(50),
        };
        let counts = BillingCounts {
            basic: 5,    // 50 cents -> Charged (balance 70 -> 20)
            single: 2,   // 60 cents -> Partial (balance 20 -> 0)
            sessions: 1, // 50 cents -> Pending (balance 0 -> 0)
        };

        let mut balance = 70;
        let entries = settle_account(
            "acct-prepaid",
            BillingRegime::Prepaid,
            &prices,
            &mut balance,
            &counts,
        );

        assert_eq!(balance, 0);
        assert_eq!(entries.len(), 3);

        assert_eq!(entries[0].billing_type, BillingType::Basic);
        assert_eq!(entries[0].amount_cents, 50);
        assert_eq!(entries[0].charged_cents, 50);
        assert_eq!(entries[0].status, LedgerStatus::Charged);

        assert_eq!(entries[1].billing_type, BillingType::Single);
        assert_eq!(entries[1].amount_cents, 60);
        assert_eq!(entries[1].charged_cents, 20);
        assert_eq!(entries[1].status, LedgerStatus::Partial);

        assert_eq!(entries[2].billing_type, BillingType::Session);
        assert_eq!(entries[2].amount_cents, 50);
        assert_eq!(entries[2].charged_cents, 0);
        assert_eq!(entries[2].status, LedgerStatus::Pending);
    }

    #[test]
    fn prepaid_free_skipped_and_zero_counts() {
        let prices = UnitPrices {
            basic_cents: Some(0),
            single_cents: None,
            session_cents: Some(100),
        };
        let counts = BillingCounts {
            basic: 4,
            single: 2,
            sessions: 0,
        };

        let mut balance = 500;
        let entries = settle_account(
            "acct-edge",
            BillingRegime::Prepaid,
            &prices,
            &mut balance,
            &counts,
        );

        assert_eq!(balance, 500);
        assert_eq!(entries.len(), 2);

        assert_eq!(entries[0].billing_type, BillingType::Basic);
        assert_eq!(entries[0].amount_cents, 0);
        assert_eq!(entries[0].charged_cents, 0);
        assert_eq!(entries[0].status, LedgerStatus::Free);

        assert_eq!(entries[1].billing_type, BillingType::Single);
        assert_eq!(entries[1].amount_cents, 0);
        assert_eq!(entries[1].charged_cents, 0);
        assert_eq!(entries[1].status, LedgerStatus::Skipped);
    }

    #[test]
    fn tracker_records_and_snapshots_valid_json() {
        let tracker = BillingTracker::new();
        tracker.record_basic();
        tracker.record_classified(BillingType::Basic);
        tracker.record_single();
        tracker.record_classified(BillingType::Single);
        tracker.record_classified(BillingType::Single);
        tracker.record_session();
        tracker.record_classified(BillingType::Session);
        tracker.record_click();

        let parsed: serde_json::Value = serde_json::from_str(&tracker.snapshot_json()).unwrap();
        assert_eq!(parsed["basic"], 2);
        assert_eq!(parsed["single"], 3);
        assert_eq!(parsed["sessions"], 2);
        assert_eq!(parsed["clicks"], 1);
    }
}
