//! PostgreSQL 16 OLTP bootstrap loader and lock-free `DashMap` cache.
//! The hot path only reads from RAM and never issues synchronous SQL queries.

use std::sync::Arc;
use std::time::Duration;

use dashmap::DashMap;
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgPool, Row};

#[derive(Debug, Clone)]
pub struct ClientRecord {
    pub id: String,
    pub rate_limit_tps: i32,
    pub active: bool,
}

#[derive(Debug, Clone)]
pub struct CampaignRecord {
    pub id: String,
    pub client_id: String,
    pub fallback_enabled: bool,
    pub active: bool,
}

/// Lock-free RAM cache of OLTP entities loaded from PostgreSQL 16.
pub struct OltpCache {
    pub clients: DashMap<String, ClientRecord>,
    pub api_keys: DashMap<String, String>,
    pub campaigns: DashMap<String, CampaignRecord>,
    pub balances: DashMap<String, i64>,
}

impl OltpCache {
    /// Creates an in-memory cache seeded with default local values (used when Postgres is disabled).
    pub fn with_defaults() -> Arc<Self> {
        let cache = Arc::new(Self {
            clients: DashMap::new(),
            api_keys: DashMap::new(),
            campaigns: DashMap::new(),
            balances: DashMap::new(),
        });
        cache.clients.insert(
            "default".into(),
            ClientRecord {
                id: "default".into(),
                rate_limit_tps: 500_000,
                active: true,
            },
        );
        cache.api_keys.insert("dev-key-default".into(), "default".into());
        cache.campaigns.insert(
            "camp-default".into(),
            CampaignRecord {
                id: "camp-default".into(),
                client_id: "default".into(),
                fallback_enabled: true,
                active: true,
            },
        );
        cache.balances.insert("default".into(), 10_000_000);
        cache
    }

    /// Connects to PostgreSQL 16, loads initial state into RAM, and returns `(cache, pool)`.
    pub async fn connect_and_load(database_url: &str) -> anyhow::Result<(Arc<Self>, PgPool)> {
        let pool = PgPoolOptions::new()
            .max_connections(4)
            .acquire_timeout(Duration::from_secs(5))
            .connect(database_url)
            .await?;

        let cache = Arc::new(Self {
            clients: DashMap::new(),
            api_keys: DashMap::new(),
            campaigns: DashMap::new(),
            balances: DashMap::new(),
        });

        cache.refresh(&pool).await?;
        Ok((cache, pool))
    }

    /// Reloads clients, API keys, campaigns, and credit balances from Postgres into `DashMap`.
    pub async fn refresh(&self, pool: &PgPool) -> anyhow::Result<()> {
        let client_rows = sqlx::query("SELECT id, rate_limit_tps, active FROM clients")
            .fetch_all(pool)
            .await?;
        for row in client_rows {
            let id: String = row.get("id");
            let rate_limit_tps: i32 = row.get("rate_limit_tps");
            let active: bool = row.get("active");
            self.clients.insert(
                id.clone(),
                ClientRecord {
                    id,
                    rate_limit_tps,
                    active,
                },
            );
        }

        let key_rows =
            sqlx::query("SELECT key_hash, client_id FROM api_keys WHERE active = TRUE")
                .fetch_all(pool)
                .await?;
        for row in key_rows {
            let key_hash: String = row.get("key_hash");
            let client_id: String = row.get("client_id");
            self.api_keys.insert(key_hash, client_id);
        }

        let camp_rows = sqlx::query(
            "SELECT id, client_id, fallback_enabled, active FROM campaigns WHERE active = TRUE",
        )
        .fetch_all(pool)
        .await?;
        for row in camp_rows {
            let id: String = row.get("id");
            let client_id: String = row.get("client_id");
            let fallback_enabled: bool = row.get("fallback_enabled");
            let active: bool = row.get("active");
            self.campaigns.insert(
                id.clone(),
                CampaignRecord {
                    id,
                    client_id,
                    fallback_enabled,
                    active,
                },
            );
        }

        let bal_rows = sqlx::query("SELECT client_id, balance_units FROM credit_balances")
            .fetch_all(pool)
            .await?;
        for row in bal_rows {
            let client_id: String = row.get("client_id");
            let balance_units: i64 = row.get("balance_units");
            self.balances.insert(client_id, balance_units);
        }

        Ok(())
    }

    /// Resolves `client_id` from an optional `X-Api-Key` header in RAM (zero SQL).
    #[inline]
    pub fn resolve_client_by_api_key(&self, api_key: &str) -> Option<String> {
        self.api_keys.get(api_key).map(|v| v.value().clone())
    }

    /// Spawns a periodic background refresh task isolated from the hot path.
    pub fn spawn_refresh_loop(cache: Arc<Self>, pool: PgPool, interval: Duration) {
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.tick().await; // skip immediate tick
            loop {
                ticker.tick().await;
                if let Err(err) = cache.refresh(&pool).await {
                    tracing::warn!(error = %err, "OLTP cache refresh failed");
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_cache_resolves_api_key_without_sql() {
        let cache = OltpCache::with_defaults();
        assert_eq!(
            cache.resolve_client_by_api_key("dev-key-default"),
            Some("default".to_string())
        );
        assert_eq!(cache.resolve_client_by_api_key("unknown"), None);
    }
}
