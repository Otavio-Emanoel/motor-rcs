//! OAuth bearer token cache and refresh manager for RBM gateway credentials.
//!
//! Credentials are loaded strictly from environment variables (`RBM_ACCESS_TOKEN`,
//! `RBM_CREDENTIALS_FILE`, `RBM_CREDENTIALS_JSON`) and never hardcoded.

use std::fmt;
use std::sync::RwLock;
use std::time::{Duration, Instant};

use dashmap::DashMap;

/// Default token cache TTL (1 hour).
pub const DEFAULT_TOKEN_TTL: Duration = Duration::from_secs(3600);

/// Default pre-expiry refresh margin (5 minutes).
pub const DEFAULT_REFRESH_MARGIN: Duration = Duration::from_secs(300);

/// Cached OAuth bearer token with monotonic expiration timestamp.
#[derive(Clone)]
pub struct CachedToken {
    pub token: String,
    pub expires_at: Instant,
}

impl fmt::Debug for CachedToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CachedToken")
            .field("token", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Manages cached default and per-agent RBM bearer tokens with proactive refresh margins
/// and immediate invalidation on HTTP 401 responses.
pub struct OAuthTokenManager {
    default_token: RwLock<Option<CachedToken>>,
    agent_tokens: DashMap<String, CachedToken>,
    refresh_margin: Duration,
    credentials_file: Option<String>,
    credentials_json: Option<String>,
    credentials_configured: bool,
}

impl fmt::Debug for OAuthTokenManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let has_default = self.default_token.read().map(|g| g.is_some()).unwrap_or(false);
        f.debug_struct("OAuthTokenManager")
            .field("has_default_token", &has_default)
            .field("agent_override_count", &self.agent_tokens.len())
            .field("refresh_margin", &self.refresh_margin)
            .field("has_credentials_file", &self.credentials_file.is_some())
            .field("has_credentials_json", &self.credentials_json.is_some())
            .field("credentials_configured", &self.credentials_configured)
            .finish()
    }
}

impl Default for OAuthTokenManager {
    fn default() -> Self {
        Self::new()
    }
}

impl OAuthTokenManager {
    /// Creates an empty manager with default TTL/margin settings and no configured credentials.
    pub fn new() -> Self {
        Self {
            default_token: RwLock::new(None),
            agent_tokens: DashMap::new(),
            refresh_margin: DEFAULT_REFRESH_MARGIN,
            credentials_file: None,
            credentials_json: None,
            credentials_configured: false,
        }
    }

    /// Loads credential configuration strictly from environment variables:
    /// - `RBM_ACCESS_TOKEN`: seeds the default cached token with [`DEFAULT_TOKEN_TTL`].
    /// - `RBM_CREDENTIALS_FILE`: marks credentials configured from a file path.
    /// - `RBM_CREDENTIALS_JSON`: marks credentials configured from inline JSON.
    pub fn from_env() -> Self {
        let mut mgr = Self::new();

        if let Ok(tok) = std::env::var("RBM_ACCESS_TOKEN") {
            let trimmed = tok.trim();
            if !trimmed.is_empty() {
                mgr.register_default_token(trimmed.to_owned(), DEFAULT_TOKEN_TTL);
                mgr.credentials_configured = true;
            }
        }

        if let Ok(file) = std::env::var("RBM_CREDENTIALS_FILE") {
            let trimmed = file.trim();
            if !trimmed.is_empty() {
                mgr.credentials_file = Some(trimmed.to_owned());
                mgr.credentials_configured = true;
            }
        }

        if let Ok(json) = std::env::var("RBM_CREDENTIALS_JSON") {
            let trimmed = json.trim();
            if !trimmed.is_empty() {
                mgr.credentials_json = Some(trimmed.to_owned());
                mgr.credentials_configured = true;
            }
        }

        mgr
    }

    #[inline]
    fn is_fresh(&self, cached: &CachedToken) -> bool {
        cached
            .expires_at
            .saturating_duration_since(Instant::now())
            > self.refresh_margin
    }

    /// Stores a per-agent token override with the given TTL.
    pub fn register_agent_token(&self, agent_gw_id: &str, token: String, ttl: Duration) {
        let expires_at = Instant::now() + ttl;
        self.agent_tokens.insert(
            agent_gw_id.to_owned(),
            CachedToken { token, expires_at },
        );
    }

    /// Stores the default fallback token with the given TTL.
    pub fn register_default_token(&self, token: String, ttl: Duration) {
        let expires_at = Instant::now() + ttl;
        let mut guard = self.default_token.write().unwrap_or_else(|e| e.into_inner());
        *guard = Some(CachedToken { token, expires_at });
    }

    /// Returns a fresh cached token if available.
    ///
    /// Checks the per-agent override first (when `agent_gw_id` is `Some`), then falls back
    /// to the default token. Returns `None` if missing or within the pre-expiry refresh margin.
    pub fn get_token(&self, agent_gw_id: Option<&str>) -> Option<String> {
        if let Some(id) = agent_gw_id {
            if let Some(entry) = self.agent_tokens.get(id) {
                return self.is_fresh(&entry).then(|| entry.token.clone());
            }
        }

        let guard = self.default_token.read().unwrap_or_else(|e| e.into_inner());
        guard
            .as_ref()
            .filter(|c| self.is_fresh(c))
            .map(|c| c.token.clone())
    }

    /// Returns a fresh cached token or invokes `fetcher` to obtain and cache a new one.
    pub fn get_or_refresh<F>(&self, agent_gw_id: Option<&str>, fetcher: F) -> anyhow::Result<String>
    where
        F: FnOnce(Option<&str>) -> anyhow::Result<(String, Duration)>,
    {
        if let Some(token) = self.get_token(agent_gw_id) {
            return Ok(token);
        }

        let (token, ttl) = fetcher(agent_gw_id)?;
        match agent_gw_id {
            Some(id) => self.register_agent_token(id, token.clone(), ttl),
            None => self.register_default_token(token.clone(), ttl),
        }
        Ok(token)
    }

    /// Removes the cached token for `agent_gw_id` (or the default token when `None`) so the
    /// next lookup triggers an immediate refresh.
    pub fn invalidate_on_401(&self, agent_gw_id: Option<&str>) {
        match agent_gw_id {
            Some(id) => {
                self.agent_tokens.remove(id);
            }
            None => {
                let mut guard = self.default_token.write().unwrap_or_else(|e| e.into_inner());
                *guard = None;
            }
        }
    }

    /// Returns `true` if any credential env var was loaded or any token is cached.
    pub fn has_credentials_configured(&self) -> bool {
        if self.credentials_configured || !self.agent_tokens.is_empty() {
            return true;
        }
        self.default_token
            .read()
            .map(|g| g.is_some())
            .unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[test]
    fn empty_manager_has_no_token_or_credentials() {
        let mgr = OAuthTokenManager::new();
        assert!(!mgr.has_credentials_configured());
        assert_eq!(mgr.get_token(None), None);
        assert_eq!(mgr.get_token(Some("gw-1")), None);
    }

    #[test]
    fn caches_default_token_and_skips_redundant_refresh() {
        let mgr = OAuthTokenManager::new();
        let calls = AtomicUsize::new(0);

        let tok1 = mgr
            .get_or_refresh(None, |_| {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(("tok-default-1".to_owned(), DEFAULT_TOKEN_TTL))
            })
            .unwrap();
        let tok2 = mgr
            .get_or_refresh(None, |_| {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(("tok-default-2".to_owned(), DEFAULT_TOKEN_TTL))
            })
            .unwrap();

        assert_eq!(tok1, "tok-default-1");
        assert_eq!(tok2, "tok-default-1");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(mgr.has_credentials_configured());
    }

    #[test]
    fn respects_pre_expiry_refresh_margin() {
        let mgr = OAuthTokenManager::new();
        // TTL within the 300s refresh margin must be treated as stale immediately.
        mgr.register_default_token("expiring-soon".to_owned(), Duration::from_secs(250));
        assert_eq!(mgr.get_token(None), None);

        let refreshed = mgr
            .get_or_refresh(None, |_| Ok(("fresh-token".to_owned(), Duration::from_secs(3600))))
            .unwrap();
        assert_eq!(refreshed, "fresh-token");
        assert_eq!(mgr.get_token(None), Some("fresh-token".to_owned()));
    }

    #[test]
    fn per_agent_override_takes_precedence_and_stale_override_forces_refresh() {
        let mgr = OAuthTokenManager::new();
        mgr.register_default_token("default-tok".to_owned(), DEFAULT_TOKEN_TTL);
        mgr.register_agent_token("agent-a", "agent-a-tok".to_owned(), DEFAULT_TOKEN_TTL);

        assert_eq!(mgr.get_token(Some("agent-a")), Some("agent-a-tok".to_owned()));
        assert_eq!(mgr.get_token(Some("agent-b")), Some("default-tok".to_owned()));
        assert_eq!(mgr.get_token(None), Some("default-tok".to_owned()));

        // Stale per-agent override must not silently return the default token.
        mgr.register_agent_token("agent-a", "agent-a-stale".to_owned(), Duration::from_secs(60));
        assert_eq!(mgr.get_token(Some("agent-a")), None);

        let updated = mgr
            .get_or_refresh(Some("agent-a"), |id| {
                assert_eq!(id, Some("agent-a"));
                Ok(("agent-a-renewed".to_owned(), DEFAULT_TOKEN_TTL))
            })
            .unwrap();
        assert_eq!(updated, "agent-a-renewed");
        assert_eq!(mgr.get_token(Some("agent-a")), Some("agent-a-renewed".to_owned()));
    }

    #[test]
    fn invalidate_on_401_clears_only_targeted_scope() {
        let mgr = OAuthTokenManager::new();
        mgr.register_default_token("default-tok".to_owned(), DEFAULT_TOKEN_TTL);
        mgr.register_agent_token("agent-a", "agent-a-tok".to_owned(), DEFAULT_TOKEN_TTL);

        mgr.invalidate_on_401(None);
        assert_eq!(mgr.get_token(None), None);
        assert_eq!(mgr.get_token(Some("agent-a")), Some("agent-a-tok".to_owned()));

        mgr.invalidate_on_401(Some("agent-a"));
        assert_eq!(mgr.get_token(Some("agent-a")), None);

        let calls = AtomicUsize::new(0);
        let tok = mgr
            .get_or_refresh(Some("agent-a"), |_| {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(("agent-a-after-401".to_owned(), DEFAULT_TOKEN_TTL))
            })
            .unwrap();
        assert_eq!(tok, "agent-a-after-401");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
}
