//! PostgreSQL 16 OLTP bootstrap loader and lock-free `DashMap` cache.
//! The hot path only reads from RAM and never issues synchronous SQL queries.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use dashmap::DashMap;
use sha2::{Digest, Sha256};
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgPool, Row};

#[derive(Debug, Clone)]
pub struct ClientRecord {
    pub id: String,
    pub rate_limit_tps: i32,
    pub active: bool,
    pub billing_regime: String,
}

#[derive(Debug, Clone)]
pub struct CampaignRecord {
    pub id: String,
    pub client_id: String,
    pub fallback_enabled: bool,
    pub active: bool,
}

#[derive(Debug, Clone)]
pub struct BrandRecord {
    pub id: String,
    pub account_id: String,
    pub name: String,
    pub display_name: String,
}

#[derive(Debug, Clone)]
pub struct AgentRecord {
    pub id: String,
    pub account_id: String,
    pub gw_id: String,
    pub name: String,
    pub provider: String,
    pub enabled_fallback: bool,
    pub sms_sender_id: Option<String>,
    pub billing_config: String,
    pub active: bool,
}

/// Lock-free RAM cache of OLTP entities loaded from PostgreSQL 16.
pub struct OltpCache {
    pub clients: DashMap<String, ClientRecord>,
    pub api_keys: DashMap<String, String>,
    pub campaigns: DashMap<String, CampaignRecord>,
    pub balances: DashMap<String, i64>,
    pub brands: DashMap<String, BrandRecord>,
    pub agents: DashMap<String, AgentRecord>,
}

impl OltpCache {
    /// Creates an in-memory cache seeded with default local values (used when Postgres is disabled).
    pub fn with_defaults() -> Arc<Self> {
        let cache = Arc::new(Self {
            clients: DashMap::new(),
            api_keys: DashMap::new(),
            campaigns: DashMap::new(),
            balances: DashMap::new(),
            brands: DashMap::new(),
            agents: DashMap::new(),
        });
        cache.clients.insert(
            "default".into(),
            ClientRecord {
                id: "default".into(),
                rate_limit_tps: 500_000,
                active: true,
                billing_regime: "prepaid".into(),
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
        cache.brands.insert(
            "brand-default".into(),
            BrandRecord {
                id: "brand-default".into(),
                account_id: "default".into(),
                name: "default".into(),
                display_name: "Default Brand".into(),
            },
        );
        cache.agents.insert(
            "agent-default".into(),
            AgentRecord {
                id: "agent-default".into(),
                account_id: "default".into(),
                gw_id: "agent-default".into(),
                name: "Default RBM Agent".into(),
                provider: "rbm".into(),
                enabled_fallback: true,
                sms_sender_id: None,
                billing_config: "conversational".into(),
                active: true,
            },
        );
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
            brands: DashMap::new(),
            agents: DashMap::new(),
        });

        cache.refresh(&pool).await?;
        Ok((cache, pool))
    }

    /// Computes lowercase hex SHA-256 hash of a raw API key for storage/lookup in `api_keys.key_hash`.
    pub fn hash_api_key(raw_key: &str) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let digest = Sha256::digest(raw_key.as_bytes());
        let mut out = Vec::with_capacity(64);
        for b in digest {
            out.push(HEX[(b >> 4) as usize]);
            out.push(HEX[(b & 0x0f) as usize]);
        }
        // SAFETY: `HEX` contains strictly ASCII hex digits.
        unsafe { String::from_utf8_unchecked(out) }
    }

    /// Registers a raw API key by storing its SHA-256 hash in the RAM cache.
    pub fn insert_api_key_hashed(&self, raw_key: &str, client_id: impl Into<String>) {
        self.api_keys
            .insert(Self::hash_api_key(raw_key), client_id.into());
    }

    /// Reloads clients, API keys, campaigns, credit balances, brands, and agents
    /// from Postgres into `DashMap`, pruning any revoked, inactive, or deleted entities.
    pub async fn refresh(&self, pool: &PgPool) -> anyhow::Result<()> {
        let mut seen_clients = HashSet::new();
        match sqlx::query(
            "SELECT id, rate_limit_tps, active, COALESCE(billing_regime, 'prepaid') AS billing_regime FROM clients",
        )
        .fetch_all(pool)
        .await
        {
            Ok(client_rows) => {
                for row in client_rows {
                    let id: String = row.get("id");
                    let rate_limit_tps: i32 = row.get("rate_limit_tps");
                    let active: bool = row.get("active");
                    let billing_regime: String = row.get("billing_regime");
                    seen_clients.insert(id.clone());
                    self.clients.insert(
                        id.clone(),
                        ClientRecord {
                            id,
                            rate_limit_tps,
                            active,
                            billing_regime,
                        },
                    );
                }
            }
            Err(err) => {
                tracing::debug!(
                    error = %err,
                    "clients.billing_regime unavailable; falling back to legacy query"
                );
                let client_rows = sqlx::query("SELECT id, rate_limit_tps, active FROM clients")
                    .fetch_all(pool)
                    .await?;
                for row in client_rows {
                    let id: String = row.get("id");
                    let rate_limit_tps: i32 = row.get("rate_limit_tps");
                    let active: bool = row.get("active");
                    seen_clients.insert(id.clone());
                    self.clients.insert(
                        id.clone(),
                        ClientRecord {
                            id,
                            rate_limit_tps,
                            active,
                            billing_regime: "prepaid".into(),
                        },
                    );
                }
            }
        }
        self.clients.retain(|k, _| seen_clients.contains(k));

        let key_rows =
            sqlx::query("SELECT key_hash, client_id FROM api_keys WHERE active = TRUE")
                .fetch_all(pool)
                .await?;
        let mut seen_keys = HashSet::with_capacity(key_rows.len());
        for row in key_rows {
            let key_hash: String = row.get("key_hash");
            let client_id: String = row.get("client_id");
            seen_keys.insert(key_hash.clone());
            self.api_keys.insert(key_hash, client_id);
        }
        self.api_keys.retain(|k, _| seen_keys.contains(k));

        let camp_rows = sqlx::query(
            "SELECT id, client_id, fallback_enabled, active FROM campaigns WHERE active = TRUE",
        )
        .fetch_all(pool)
        .await?;
        let mut seen_camps = HashSet::with_capacity(camp_rows.len());
        for row in camp_rows {
            let id: String = row.get("id");
            let client_id: String = row.get("client_id");
            let fallback_enabled: bool = row.get("fallback_enabled");
            let active: bool = row.get("active");
            seen_camps.insert(id.clone());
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
        self.campaigns.retain(|k, _| seen_camps.contains(k));

        let bal_rows = sqlx::query("SELECT client_id, balance_units FROM credit_balances")
            .fetch_all(pool)
            .await?;
        let mut seen_bals = HashSet::with_capacity(bal_rows.len());
        for row in bal_rows {
            let client_id: String = row.get("client_id");
            let balance_units: i64 = row.get("balance_units");
            seen_bals.insert(client_id.clone());
            self.balances.insert(client_id, balance_units);
        }
        self.balances.retain(|k, _| seen_bals.contains(k));

        match sqlx::query(
            "SELECT id, account_id, name, display_name FROM brands WHERE archived_at IS NULL",
        )
        .fetch_all(pool)
        .await
        {
            Ok(brand_rows) => {
                let mut seen_brands = HashSet::with_capacity(brand_rows.len());
                for row in brand_rows {
                    let id: String = row.get("id");
                    let account_id: String = row.get("account_id");
                    let name: String = row.get("name");
                    let display_name: String = row.get("display_name");
                    seen_brands.insert(id.clone());
                    self.brands.insert(
                        id.clone(),
                        BrandRecord {
                            id,
                            account_id,
                            name,
                            display_name,
                        },
                    );
                }
                self.brands.retain(|k, _| seen_brands.contains(k));
            }
            Err(err) => {
                tracing::debug!(error = %err, "OLTP brands table unavailable; skipping");
            }
        }

        match sqlx::query(
            "SELECT id, account_id, gw_id, name, provider, enabled_fallback, sms_sender_id, billing_config, (status = 'active' AND archived_at IS NULL) AS active FROM agents",
        )
        .fetch_all(pool)
        .await
        {
            Ok(agent_rows) => {
                let mut seen_agents = HashSet::with_capacity(agent_rows.len());
                for row in agent_rows {
                    let id: String = row.get("id");
                    let account_id: String = row.get("account_id");
                    let gw_id: String = row.get("gw_id");
                    let name: String = row.get("name");
                    let provider: String = row.get("provider");
                    let enabled_fallback: bool = row.get("enabled_fallback");
                    let sms_sender_id: Option<String> = row.get("sms_sender_id");
                    let billing_config: String = row.get("billing_config");
                    let active: bool = row.get("active");
                    seen_agents.insert(id.clone());
                    self.agents.insert(
                        id.clone(),
                        AgentRecord {
                            id,
                            account_id,
                            gw_id,
                            name,
                            provider,
                            enabled_fallback,
                            sms_sender_id,
                            billing_config,
                            active,
                        },
                    );
                }
                self.agents.retain(|k, _| seen_agents.contains(k));
            }
            Err(err) => {
                tracing::debug!(error = %err, "OLTP agents table unavailable; skipping");
            }
        }

        Ok(())
    }

    /// Resolves `client_id` from an API key in RAM (zero SQL), supporting both
    /// SHA-256 hashed `key_hash` entries and legacy plaintext dev keys.
    #[inline]
    pub fn resolve_client_by_api_key(&self, api_key: &str) -> Option<String> {
        let hashed = Self::hash_api_key(api_key);
        self.api_keys
            .get(&hashed)
            .or_else(|| self.api_keys.get(api_key))
            .map(|v| v.value().clone())
    }

    /// Authenticates a request in RAM (zero SQL) by checking `api_key` first, then
    /// `bearer` (stripping an optional `"Bearer "` / `"bearer "` prefix and trimming).
    /// Returns the `ClientRecord` only if the key resolves to an active client.
    #[inline]
    pub fn authenticate_request(
        &self,
        api_key: Option<&str>,
        bearer: Option<&str>,
    ) -> Option<ClientRecord> {
        let candidate_key = api_key
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                bearer.and_then(|raw| {
                    let trimmed = raw.trim();
                    let token = if trimmed
                        .get(..7)
                        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("bearer "))
                    {
                        trimmed[7..].trim()
                    } else {
                        trimmed
                    };
                    if token.is_empty() {
                        None
                    } else {
                        Some(token)
                    }
                })
            })?;

        let client_id = self.resolve_client_by_api_key(candidate_key)?;
        let client = self.clients.get(&client_id)?;
        if !client.active {
            return None;
        }
        Some(client.value().clone())
    }

    /// Returns a snapshot of all cached agent records.
    pub fn list_agents(&self) -> Vec<AgentRecord> {
        self.agents
            .iter()
            .map(|entry| entry.value().clone())
            .collect()
    }

    /// Returns a snapshot of all cached brand records.
    pub fn list_brands(&self) -> Vec<BrandRecord> {
        self.brands
            .iter()
            .map(|entry| entry.value().clone())
            .collect()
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

    #[test]
    fn authenticate_request_accepts_valid_api_key() {
        let cache = OltpCache::with_defaults();
        let client = cache
            .authenticate_request(Some("dev-key-default"), None)
            .expect("expected valid client");
        assert_eq!(client.id, "default");
        assert_eq!(client.billing_regime, "prepaid");
        assert!(client.active);
    }

    #[test]
    fn authenticate_request_accepts_valid_bearer() {
        let cache = OltpCache::with_defaults();
        let c1 = cache
            .authenticate_request(None, Some("Bearer dev-key-default"))
            .expect("expected valid Bearer client");
        assert_eq!(c1.id, "default");

        let c2 = cache
            .authenticate_request(None, Some("  bearer   dev-key-default  "))
            .expect("expected valid lowercase bearer client");
        assert_eq!(c2.id, "default");

        let c3 = cache
            .authenticate_request(Some("   "), Some("dev-key-default"))
            .expect("expected fallback to bearer when api_key is blank");
        assert_eq!(c3.id, "default");
    }

    #[test]
    fn authenticate_request_rejects_inactive_client() {
        let cache = OltpCache::with_defaults();
        cache.clients.insert(
            "inactive".into(),
            ClientRecord {
                id: "inactive".into(),
                rate_limit_tps: 100,
                active: false,
                billing_regime: "postpaid".into(),
            },
        );
        cache.api_keys.insert("inactive-key".into(), "inactive".into());

        assert!(cache.authenticate_request(Some("inactive-key"), None).is_none());
        assert!(cache
            .authenticate_request(None, Some("Bearer inactive-key"))
            .is_none());
    }

    #[test]
    fn authenticate_request_rejects_unknown_key() {
        let cache = OltpCache::with_defaults();
        assert!(cache.authenticate_request(Some("unknown"), None).is_none());
        assert!(cache
            .authenticate_request(None, Some("Bearer unknown"))
            .is_none());
        assert!(cache.authenticate_request(None, None).is_none());
        assert!(cache
            .authenticate_request(Some("unknown"), Some("Bearer dev-key-default"))
            .is_none());
    }

    #[test]
    fn hashed_api_key_auth_and_revocation_work() {
        let cache = OltpCache::with_defaults();
        cache.insert_api_key_hashed("super-secret-prod-key", "default");
        let client = cache
            .authenticate_request(Some("super-secret-prod-key"), None)
            .expect("SHA-256 hashed key should authenticate");
        assert_eq!(client.id, "default");

        // Simulating revocation retain behavior
        let active: HashSet<String> = HashSet::new();
        cache.api_keys.retain(|k, _| active.contains(k));
        assert!(cache
            .authenticate_request(Some("super-secret-prod-key"), None)
            .is_none());
    }

    #[test]
    fn default_cache_seeds_brand_and_agent() {
        let cache = OltpCache::with_defaults();
        let brands = cache.list_brands();
        assert_eq!(brands.len(), 1);
        assert_eq!(brands[0].id, "brand-default");
        assert_eq!(brands[0].account_id, "default");

        let agents = cache.list_agents();
        assert_eq!(agents.len(), 1);
        assert_eq!(agents[0].id, "agent-default");
        assert_eq!(agents[0].account_id, "default");
        assert_eq!(agents[0].gw_id, "agent-default");
        assert!(agents[0].enabled_fallback);
        assert!(agents[0].active);
    }
}
