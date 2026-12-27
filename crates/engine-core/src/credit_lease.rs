//! Prepaid credit leasing: reserves atomic credit blocks from Postgres (or an
//! in-memory backing store for tests), debits locally via lock-free `AtomicI64`,
//! and refills in the background when remaining leased units drop below 20%.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::Arc;

use dashmap::DashMap;

/// Default block size reserved per Postgres lease refill.
pub const DEFAULT_LEASE_BLOCK_SIZE: i64 = 500;

/// Result of attempting a local prepaid credit debit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DebitOutcome {
    Allowed { remaining_local: i64 },
    Denied,
}

/// Boxed future returned by [`CreditRefiller::reserve_block`].
pub type RefillFuture<'a> = Pin<Box<dyn Future<Output = Result<i64, String>> + Send + 'a>>;

/// Backing store responsible for atomically reserving credit blocks for an account.
pub trait CreditRefiller: Send + Sync {
    /// Atomically deducts up to `requested` units from `account_id` and returns
    /// the number of units actually granted (`0` when depleted).
    fn reserve_block<'a>(&'a self, account_id: &'a str, requested: i64) -> RefillFuture<'a>;
}

/// Thread-safe in-memory refiller for unit/integration tests and standalone mode.
pub struct InMemoryCreditRefiller {
    balances: DashMap<String, AtomicI64>,
}

impl InMemoryCreditRefiller {
    /// Creates an empty in-memory credit ledger.
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            balances: DashMap::new(),
        })
    }

    /// Sets the available balance for `account_id`.
    pub fn set_balance(&self, account_id: &str, balance: i64) {
        self.balances
            .entry(account_id.to_string())
            .and_modify(|v| v.store(balance, Ordering::Release))
            .or_insert_with(|| AtomicI64::new(balance));
    }

    /// Reads the unleased balance remaining in the backing store.
    pub fn get_balance(&self, account_id: &str) -> i64 {
        self.balances
            .get(account_id)
            .map(|v| v.load(Ordering::Acquire))
            .unwrap_or(0)
    }
}

impl Default for InMemoryCreditRefiller {
    fn default() -> Self {
        Self {
            balances: DashMap::new(),
        }
    }
}

impl CreditRefiller for InMemoryCreditRefiller {
    fn reserve_block<'a>(&'a self, account_id: &'a str, requested: i64) -> RefillFuture<'a> {
        let account = account_id.to_string();
        Box::pin(async move {
            if requested <= 0 {
                return Ok(0);
            }
            let Some(entry) = self.balances.get(&account) else {
                return Ok(0);
            };
            loop {
                let current = entry.load(Ordering::Acquire);
                if current <= 0 {
                    return Ok(0);
                }
                let grant = current.min(requested);
                if entry
                    .compare_exchange_weak(
                        current,
                        current - grant,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok()
                {
                    return Ok(grant);
                }
            }
        })
    }
}

/// Postgres-backed atomic credit block refiller using row-level `FOR UPDATE` locking.
///
/// Expected schema:
/// ```sql
/// CREATE TABLE IF NOT EXISTS credit_balances (
///     account_id TEXT PRIMARY KEY,
///     balance BIGINT NOT NULL DEFAULT 0 CHECK (balance >= 0),
///     updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
/// );
/// ```
pub struct PostgresCreditRefiller {
    pool: sqlx::PgPool,
}

impl PostgresCreditRefiller {
    pub fn new(pool: sqlx::PgPool) -> Arc<Self> {
        Arc::new(Self { pool })
    }
}

impl CreditRefiller for PostgresCreditRefiller {
    fn reserve_block<'a>(&'a self, account_id: &'a str, requested: i64) -> RefillFuture<'a> {
        let pool = self.pool.clone();
        let account = account_id.to_string();
        Box::pin(async move {
            if requested <= 0 {
                return Ok(0);
            }
            let row: (i64,) = sqlx::query_as(
                r#"
                WITH snapshot AS (
                    SELECT account_id, balance
                    FROM credit_balances
                    WHERE account_id = $1 AND balance > 0
                    FOR UPDATE
                ),
                updated AS (
                    UPDATE credit_balances c
                    SET balance = CASE WHEN s.balance >= $2 THEN s.balance - $2 ELSE 0 END,
                        updated_at = now()
                    FROM snapshot s
                    WHERE c.account_id = s.account_id
                    RETURNING LEAST(s.balance, $2)::bigint AS granted
                )
                SELECT COALESCE((SELECT granted FROM updated), 0)::bigint
                "#,
            )
            .bind(&account)
            .bind(requested)
            .fetch_one(&pool)
            .await
            .map_err(|e| format!("postgres credit lease refill failed: {e}"))?;
            Ok(row.0)
        })
    }
}

struct LeaseEntry {
    remaining: AtomicI64,
    refilling: AtomicBool,
    exhausted: AtomicBool,
}

/// Manages lock-free local prepaid credit leases with background low-watermark refill.
pub struct CreditLeaseManager {
    block_size: i64,
    low_watermark: i64,
    leases: DashMap<String, Arc<LeaseEntry>>,
    refiller: Arc<dyn CreditRefiller>,
}

impl CreditLeaseManager {
    /// Creates a new lease manager with the specified block size (minimum `1`).
    pub fn new(refiller: Arc<dyn CreditRefiller>, block_size: i64) -> Arc<Self> {
        let block = block_size.max(1);
        let low_watermark = (block / 5).max(1);
        Arc::new(Self {
            block_size: block,
            low_watermark,
            leases: DashMap::new(),
            refiller,
        })
    }

    /// Returns the configured reservation block size.
    #[inline]
    pub fn block_size(&self) -> i64 {
        self.block_size
    }

    /// Returns the low-watermark threshold (20% of `block_size`) triggering background refill.
    #[inline]
    pub fn low_watermark(&self) -> i64 {
        self.low_watermark
    }

    /// Returns the currently leased local balance for `account_id` (0 if unleased).
    pub fn local_remaining(&self, account_id: &str) -> i64 {
        self.leases
            .get(account_id)
            .map(|e| e.remaining.load(Ordering::Acquire))
            .unwrap_or(0)
    }

    /// Resets the exhausted marker so an account that received a top-up can lease again.
    pub fn mark_topped_up(&self, account_id: &str) {
        if let Some(entry) = self.leases.get(account_id) {
            entry.exhausted.store(false, Ordering::Release);
        }
    }

    /// Synchronously refills a block from the backing store into the local lease.
    pub async fn refill_now(&self, account_id: &str) -> Result<i64, String> {
        let entry = self.get_or_create_entry(account_id);
        let granted = self.refiller.reserve_block(account_id, self.block_size).await?;
        if granted > 0 {
            entry.remaining.fetch_add(granted, Ordering::AcqRel);
            entry.exhausted.store(false, Ordering::Release);
        } else {
            entry.exhausted.store(true, Ordering::Release);
        }
        Ok(granted)
    }

    /// Attempts a lock-free local debit of `units`.
    ///
    /// On success, triggers a background refill when remaining leased credits drop to
    /// or below the 20% low watermark. On underflow, restores the local counter and
    /// returns [`DebitOutcome::Denied`].
    pub fn try_debit(&self, account_id: &str, units: i64) -> DebitOutcome {
        if units <= 0 {
            return DebitOutcome::Allowed {
                remaining_local: self.local_remaining(account_id),
            };
        }
        let Some(entry_ref) = self.leases.get(account_id) else {
            return DebitOutcome::Denied;
        };
        let entry = Arc::clone(entry_ref.value());
        drop(entry_ref);

        let prev = entry.remaining.fetch_sub(units, Ordering::AcqRel);
        if prev >= units {
            let remaining_local = prev - units;
            if remaining_local <= self.low_watermark {
                self.spawn_background_refill(account_id, entry);
            }
            DebitOutcome::Allowed { remaining_local }
        } else {
            // Restore deducted units on underflow so concurrent readers never see negative debt.
            entry.remaining.fetch_add(units, Ordering::AcqRel);
            self.spawn_background_refill(account_id, entry);
            DebitOutcome::Denied
        }
    }

    /// Fast-path local debit that falls back to one synchronous refill when an account
    /// has no leased credits yet (or needs an immediate refill before failing with Denied).
    pub async fn try_debit_with_refill(&self, account_id: &str, units: i64) -> DebitOutcome {
        if let allowed @ DebitOutcome::Allowed { .. } = self.try_debit(account_id, units) {
            return allowed;
        }
        let entry = self.get_or_create_entry(account_id);
        if entry.exhausted.load(Ordering::Acquire) {
            return DebitOutcome::Denied;
        }
        match self.refill_now(account_id).await {
            Ok(granted) if granted > 0 => self.try_debit(account_id, units),
            Ok(_) => DebitOutcome::Denied,
            Err(err) => {
                tracing::warn!(account_id, error = %err, "credit lease refill error");
                DebitOutcome::Denied
            }
        }
    }

    fn get_or_create_entry(&self, account_id: &str) -> Arc<LeaseEntry> {
        self.leases
            .entry(account_id.to_string())
            .or_insert_with(|| {
                Arc::new(LeaseEntry {
                    remaining: AtomicI64::new(0),
                    refilling: AtomicBool::new(false),
                    exhausted: AtomicBool::new(false),
                })
            })
            .clone()
    }

    fn spawn_background_refill(&self, account_id: &str, entry: Arc<LeaseEntry>) {
        if entry.exhausted.load(Ordering::Acquire) {
            return;
        }
        if entry
            .refilling
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            entry.refilling.store(false, Ordering::Release);
            return;
        };
        let refiller = Arc::clone(&self.refiller);
        let account = account_id.to_string();
        let block = self.block_size;
        handle.spawn(async move {
            match refiller.reserve_block(&account, block).await {
                Ok(granted) if granted > 0 => {
                    entry.remaining.fetch_add(granted, Ordering::AcqRel);
                }
                Ok(_) => {
                    entry.exhausted.store(true, Ordering::Release);
                }
                Err(err) => {
                    tracing::warn!(account_id = %account, error = %err, "background credit lease refill failed");
                }
            }
            entry.refilling.store(false, Ordering::Release);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn leases_blocks_refills_at_low_watermark_and_denies_when_depleted() {
        let store = InMemoryCreditRefiller::new();
        store.set_balance("acct-1", 12);
        let mgr = CreditLeaseManager::new(store.clone(), 5);
        assert_eq!(mgr.low_watermark(), 1);

        // First call eagerly reserves block of 5 (leaving 7 in backing store).
        assert_eq!(
            mgr.try_debit_with_refill("acct-1", 1).await,
            DebitOutcome::Allowed { remaining_local: 4 }
        );
        assert_eq!(store.get_balance("acct-1"), 7);

        // Debit down to 1 -> triggers background refill of next 5
        assert!(matches!(
            mgr.try_debit("acct-1", 3),
            DebitOutcome::Allowed { remaining_local: 1 }
        ));
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(store.get_balance("acct-1"), 2);
        assert_eq!(mgr.local_remaining("acct-1"), 6);

        // Consume all remaining (6 leased + 2 backing store = 8)
        let mut ok_count = 4; // already consumed 4
        for _ in 0..20 {
            match mgr.try_debit_with_refill("acct-1", 1).await {
                DebitOutcome::Allowed { .. } => ok_count += 1,
                DebitOutcome::Denied => break,
            }
        }
        assert_eq!(ok_count, 12);
        assert_eq!(store.get_balance("acct-1"), 0);
        assert_eq!(mgr.local_remaining("acct-1"), 0);
        assert_eq!(mgr.try_debit("acct-1", 1), DebitOutcome::Denied);
    }

    #[tokio::test]
    async fn concurrent_debits_never_exceed_total_balance() {
        let store = InMemoryCreditRefiller::new();
        store.set_balance("acct-race", 100);
        let mgr = CreditLeaseManager::new(store.clone(), 20);
        let _ = mgr.refill_now("acct-race").await.unwrap();

        let mut handles = Vec::new();
        for _ in 0..16 {
            let m = Arc::clone(&mgr);
            handles.push(tokio::spawn(async move {
                let mut granted = 0u64;
                for _ in 0..20 {
                    if matches!(
                        m.try_debit_with_refill("acct-race", 1).await,
                        DebitOutcome::Allowed { .. }
                    ) {
                        granted += 1;
                    }
                    tokio::task::yield_now().await;
                }
                granted
            }));
        }

        let mut total = 0u64;
        for h in handles {
            total += h.await.unwrap();
        }
        assert_eq!(total, 100);
        assert_eq!(store.get_balance("acct-race"), 0);
    }
}
