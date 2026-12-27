//! Prepaid credit leasing: reserves atomic credit blocks from Postgres (`credit_balances`
//! using `client_id` / `balance_units`) or an in-memory backing store, debits locally via
//! lock-free CAS `AtomicI64`, refills at 20% low-watermark, refunds on rejection via RAII,
//! and reclaims unused leased units on graceful shutdown.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use dashmap::DashMap;

/// Default block size reserved per Postgres lease refill.
pub const DEFAULT_LEASE_BLOCK_SIZE: i64 = 500;
/// Cooldown after a zero-grant refill before hitting the backing store again (5 seconds).
const EXHAUSTED_COOLDOWN_MS: u64 = 5_000;

#[inline]
fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Result of attempting a local prepaid credit debit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DebitOutcome {
    Allowed { remaining_local: i64 },
    Denied,
}

/// Boxed future returned by [`CreditRefiller`] operations.
pub type RefillFuture<'a> = Pin<Box<dyn Future<Output = Result<i64, String>> + Send + 'a>>;

/// Backing store responsible for atomically reserving and reclaiming credit blocks.
pub trait CreditRefiller: Send + Sync {
    /// Atomically deducts up to `requested` units from `account_id` and returns
    /// the number of units actually granted (`0` when depleted).
    fn reserve_block<'a>(&'a self, account_id: &'a str, requested: i64) -> RefillFuture<'a>;

    /// Returns unspent leased units back to `account_id` (used on graceful shutdown).
    fn return_block<'a>(&'a self, account_id: &'a str, units: i64) -> RefillFuture<'a> {
        let _ = (account_id, units);
        Box::pin(async { Ok(0) })
    }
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

    fn return_block<'a>(&'a self, account_id: &'a str, units: i64) -> RefillFuture<'a> {
        let account = account_id.to_string();
        Box::pin(async move {
            if units <= 0 {
                return Ok(0);
            }
            self.balances
                .entry(account)
                .and_modify(|v| {
                    v.fetch_add(units, Ordering::AcqRel);
                })
                .or_insert_with(|| AtomicI64::new(units));
            Ok(units)
        })
    }
}

/// Postgres-backed atomic credit block refiller matching `deploy/postgres/init.sql`:
/// ```sql
/// CREATE TABLE IF NOT EXISTS credit_balances (
///     client_id TEXT PRIMARY KEY REFERENCES clients(id) ON DELETE CASCADE,
///     balance_units BIGINT NOT NULL DEFAULT 0 CHECK (balance_units >= 0),
///     updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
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
                    SELECT client_id, balance_units
                    FROM credit_balances
                    WHERE client_id = $1 AND balance_units > 0
                    FOR UPDATE
                ),
                updated AS (
                    UPDATE credit_balances c
                    SET balance_units = CASE WHEN s.balance_units >= $2 THEN s.balance_units - $2 ELSE 0 END,
                        updated_at = NOW()
                    FROM snapshot s
                    WHERE c.client_id = s.client_id
                    RETURNING LEAST(s.balance_units, $2)::bigint AS granted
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

    fn return_block<'a>(&'a self, account_id: &'a str, units: i64) -> RefillFuture<'a> {
        let pool = self.pool.clone();
        let account = account_id.to_string();
        Box::pin(async move {
            if units <= 0 {
                return Ok(0);
            }
            let res = sqlx::query(
                r#"
                UPDATE credit_balances
                SET balance_units = balance_units + $2,
                    updated_at = NOW()
                WHERE client_id = $1
                "#,
            )
            .bind(&account)
            .bind(units)
            .execute(&pool)
            .await
            .map_err(|e| format!("postgres credit lease return failed: {e}"))?;
            if res.rows_affected() > 0 {
                Ok(units)
            } else {
                Ok(0)
            }
        })
    }
}

struct LeaseEntry {
    remaining: AtomicI64,
    refilling: AtomicBool,
    exhausted_until_ms: AtomicU64,
    refill_lock: tokio::sync::Mutex<()>,
}

/// RAII guard that automatically refunds debited prepaid credits on drop unless `.commit()` is called.
pub struct CreditDebitGuard<'a> {
    mgr: &'a CreditLeaseManager,
    account_id: String,
    units: i64,
    committed: bool,
}

impl<'a> CreditDebitGuard<'a> {
    /// Marks the debited credits as permanently consumed (prevents refund on drop).
    #[inline]
    pub fn commit(mut self) {
        self.committed = true;
    }
}

impl Drop for CreditDebitGuard<'_> {
    fn drop(&mut self) {
        if !self.committed && self.units > 0 {
            self.mgr.refund(&self.account_id, self.units);
        }
    }
}

/// Manages lock-free local prepaid credit leases with background low-watermark refill,
/// CAS non-negative debits, RAII refunds, and shutdown reclamation.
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

    /// Clears the exhausted cooldown so a topped-up account can immediately lease again.
    pub fn mark_topped_up(&self, account_id: &str) {
        if let Some(entry) = self.leases.get(account_id) {
            entry.exhausted_until_ms.store(0, Ordering::Release);
        }
    }

    /// Refunds `units` back into the local lease (e.g. when a send is rejected with `503`/`500`).
    pub fn refund(&self, account_id: &str, units: i64) {
        if units <= 0 {
            return;
        }
        let entry = self.get_or_create_entry(account_id);
        entry.remaining.fetch_add(units, Ordering::AcqRel);
        entry.exhausted_until_ms.store(0, Ordering::Release);
    }

    /// Synchronously refills at least `min_units` (or `block_size`, whichever is larger)
    /// from the backing store into the local lease, serialized per account.
    pub async fn refill_at_least(&self, account_id: &str, min_units: i64) -> Result<i64, String> {
        let entry = self.get_or_create_entry(account_id);
        let _guard = entry.refill_lock.lock().await;
        // Double-check if another concurrent refiller already satisfied min_units.
        if entry.remaining.load(Ordering::Acquire) >= min_units {
            return Ok(entry.remaining.load(Ordering::Acquire));
        }
        let request = self.block_size.max(min_units);
        let granted = self.refiller.reserve_block(account_id, request).await?;
        if granted > 0 {
            entry.remaining.fetch_add(granted, Ordering::AcqRel);
            entry.exhausted_until_ms.store(0, Ordering::Release);
        } else {
            entry
                .exhausted_until_ms
                .store(now_ms().saturating_add(EXHAUSTED_COOLDOWN_MS), Ordering::Release);
        }
        Ok(granted)
    }

    /// Synchronously refills one `block_size` from the backing store into the local lease.
    pub async fn refill_now(&self, account_id: &str) -> Result<i64, String> {
        self.refill_at_least(account_id, 1).await
    }

    /// Attempts a lock-free CAS local debit of `units` (never dips negative).
    ///
    /// On success, triggers a background refill when remaining leased credits drop to
    /// or below the 20% low watermark.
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

        loop {
            let current = entry.remaining.load(Ordering::Acquire);
            if current < units {
                self.spawn_background_refill(account_id, entry);
                return DebitOutcome::Denied;
            }
            let next = current - units;
            if entry
                .remaining
                .compare_exchange_weak(current, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                if next <= self.low_watermark {
                    self.spawn_background_refill(account_id, entry);
                }
                return DebitOutcome::Allowed {
                    remaining_local: next,
                };
            }
            std::hint::spin_loop();
        }
    }

    /// Fast-path local debit that falls back to a serialized synchronous refill when
    /// leased credits are insufficient (including batches larger than `block_size`).
    pub async fn try_debit_with_refill(&self, account_id: &str, units: i64) -> DebitOutcome {
        if let allowed @ DebitOutcome::Allowed { .. } = self.try_debit(account_id, units) {
            return allowed;
        }
        let entry = self.get_or_create_entry(account_id);
        let until = entry.exhausted_until_ms.load(Ordering::Acquire);
        if until > 0 && now_ms() < until {
            return DebitOutcome::Denied;
        }
        let needed = units.saturating_sub(entry.remaining.load(Ordering::Acquire)).max(1);
        match self.refill_at_least(account_id, needed).await {
            Ok(granted) if granted > 0 => self.try_debit(account_id, units),
            Ok(_) => DebitOutcome::Denied,
            Err(err) => {
                tracing::warn!(account_id, error = %err, "credit lease refill error");
                DebitOutcome::Denied
            }
        }
    }

    /// Debits `units` and returns an RAII [`CreditDebitGuard`] that automatically refunds
    /// the units unless `.commit()` is called.
    pub async fn try_debit_guarded(
        &self,
        account_id: &str,
        units: i64,
    ) -> Option<CreditDebitGuard<'_>> {
        match self.try_debit_with_refill(account_id, units).await {
            DebitOutcome::Allowed { .. } => Some(CreditDebitGuard {
                mgr: self,
                account_id: account_id.to_string(),
                units,
                committed: false,
            }),
            DebitOutcome::Denied => None,
        }
    }

    /// Reclaims all unspent local leased credits back to the backing store on graceful shutdown.
    pub async fn reclaim_all(&self) -> i64 {
        let mut reclaimed_total = 0i64;
        let accounts: Vec<(String, Arc<LeaseEntry>)> = self
            .leases
            .iter()
            .map(|e| (e.key().clone(), Arc::clone(e.value())))
            .collect();
        for (acct, entry) in accounts {
            let unspent = entry.remaining.swap(0, Ordering::AcqRel);
            if unspent > 0 {
                match self.refiller.return_block(&acct, unspent).await {
                    Ok(returned) => {
                        reclaimed_total = reclaimed_total.saturating_add(returned);
                    }
                    Err(err) => {
                        tracing::warn!(account_id = %acct, unspent, error = %err, "failed to return unspent leased credits on shutdown");
                        entry.remaining.fetch_add(unspent, Ordering::AcqRel);
                    }
                }
            }
        }
        reclaimed_total
    }

    fn get_or_create_entry(&self, account_id: &str) -> Arc<LeaseEntry> {
        if let Some(existing) = self.leases.get(account_id) {
            return Arc::clone(existing.value());
        }
        self.leases
            .entry(account_id.to_string())
            .or_insert_with(|| {
                Arc::new(LeaseEntry {
                    remaining: AtomicI64::new(0),
                    refilling: AtomicBool::new(false),
                    exhausted_until_ms: AtomicU64::new(0),
                    refill_lock: tokio::sync::Mutex::new(()),
                })
            })
            .clone()
    }

    fn spawn_background_refill(&self, account_id: &str, entry: Arc<LeaseEntry>) {
        let until = entry.exhausted_until_ms.load(Ordering::Acquire);
        if until > 0 && now_ms() < until {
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
            let _lock = entry.refill_lock.lock().await;
            match refiller.reserve_block(&account, block).await {
                Ok(granted) if granted > 0 => {
                    entry.remaining.fetch_add(granted, Ordering::AcqRel);
                    entry.exhausted_until_ms.store(0, Ordering::Release);
                }
                Ok(_) => {
                    entry.exhausted_until_ms.store(
                        now_ms().saturating_add(EXHAUSTED_COOLDOWN_MS),
                        Ordering::Release,
                    );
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

        assert_eq!(
            mgr.try_debit_with_refill("acct-1", 1).await,
            DebitOutcome::Allowed { remaining_local: 4 }
        );
        assert_eq!(store.get_balance("acct-1"), 7);

        assert!(matches!(
            mgr.try_debit("acct-1", 3),
            DebitOutcome::Allowed { remaining_local: 1 }
        ));
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(store.get_balance("acct-1"), 2);
        assert_eq!(mgr.local_remaining("acct-1"), 6);

        let mut ok_count = 4;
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

    #[tokio::test]
    async fn guarded_debit_refunds_on_drop_supports_large_batch_and_reclaims_on_shutdown() {
        let store = InMemoryCreditRefiller::new();
        store.set_balance("acct-batch", 50);
        let mgr = CreditLeaseManager::new(store.clone(), 10);

        // Batch larger than block_size (25 > 10) succeeds via refill_at_least
        {
            let guard = mgr
                .try_debit_guarded("acct-batch", 25)
                .await
                .expect("batch larger than block_size should succeed");
            assert_eq!(mgr.local_remaining("acct-batch"), 0);
            // Drop without commit -> refunds 25 back to local lease!
            drop(guard);
        }
        assert_eq!(mgr.local_remaining("acct-batch"), 25);

        // Commit 5 units, leaving 20 locally + 25 in backing store
        let guard = mgr.try_debit_guarded("acct-batch", 5).await.unwrap();
        guard.commit();
        assert_eq!(mgr.local_remaining("acct-batch"), 20);

        // Reclaim on graceful shutdown returns unspent 20 back to store (25 + 20 = 45)
        let reclaimed = mgr.reclaim_all().await;
        assert_eq!(reclaimed, 20);
        assert_eq!(mgr.local_remaining("acct-batch"), 0);
        assert_eq!(store.get_balance("acct-batch"), 45);
    }
}
