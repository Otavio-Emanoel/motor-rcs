//! OAuth2 bearer token cache and RFC 7523 RS256 Service Account JWT refresh manager
//! for Google RBM gateway credentials.
//!
//! Credentials are loaded strictly from environment variables (`RBM_ACCESS_TOKEN`,
//! `RBM_CREDENTIALS_FILE`, `RBM_CREDENTIALS_JSON`, optional `RBM_OAUTH_SCOPE`) and
//! refreshed with per-scope singleflight locking so concurrent workers never stampede
//! the OAuth2 token endpoint.

use std::fmt;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use bytes::Bytes;
use dashmap::DashMap;
use hyper::Method;
use rsa::pkcs1v15::Pkcs1v15Sign;
use rsa::pkcs8::DecodePrivateKey;
use rsa::RsaPrivateKey;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::tls;

/// Default token cache TTL (1 hour).
pub const DEFAULT_TOKEN_TTL: Duration = Duration::from_secs(3600);

/// Default pre-expiry refresh margin (5 minutes).
pub const DEFAULT_REFRESH_MARGIN: Duration = Duration::from_secs(300);

/// Default Google OAuth2 token exchange URL.
pub const DEFAULT_GOOGLE_TOKEN_URI: &str = "https://oauth2.googleapis.com/token";

/// Default Google RBM OAuth2 scope.
pub const DEFAULT_RBM_SCOPE: &str = "https://www.googleapis.com/auth/rcsbusinessmessaging";

const TOKEN_EXCHANGE_TIMEOUT: Duration = Duration::from_secs(10);

/// Parsed Google Service Account credentials used to sign RS256 JWT assertions.
#[derive(Clone)]
pub struct ServiceAccountKey {
    pub client_email: String,
    pub private_key_id: Option<String>,
    pub token_uri: String,
    pub private_key: Arc<RsaPrivateKey>,
}

impl fmt::Debug for ServiceAccountKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServiceAccountKey")
            .field("client_email", &self.client_email)
            .field("private_key_id", &self.private_key_id)
            .field("token_uri", &self.token_uri)
            .field("private_key", &"<redacted>")
            .finish()
    }
}

#[derive(Deserialize)]
struct RawServiceAccountJson {
    client_email: String,
    private_key: String,
    #[serde(default)]
    private_key_id: Option<String>,
    #[serde(default)]
    token_uri: Option<String>,
}

#[derive(Deserialize)]
struct TokenExchangeResponse {
    access_token: String,
    #[serde(default)]
    expires_in: Option<u64>,
}

impl ServiceAccountKey {
    /// Parses a Google Cloud Service Account JSON string containing a PKCS#8 PEM RSA private key.
    pub fn from_json(json_str: &str) -> anyhow::Result<Self> {
        let raw: RawServiceAccountJson = serde_json::from_str(json_str)
            .map_err(|e| anyhow::anyhow!("invalid service account JSON: {e}"))?;
        let client_email = raw.client_email.trim().to_string();
        if client_email.is_empty() {
            anyhow::bail!("service account JSON missing client_email");
        }
        let private_key = RsaPrivateKey::from_pkcs8_pem(raw.private_key.trim())
            .map_err(|e| anyhow::anyhow!("invalid service account PKCS#8 PEM private_key: {e}"))?;
        let token_uri = raw
            .token_uri
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_GOOGLE_TOKEN_URI)
            .to_string();
        Ok(Self {
            client_email,
            private_key_id: raw.private_key_id.filter(|s| !s.trim().is_empty()),
            token_uri,
            private_key: Arc::new(private_key),
        })
    }

    /// Reads and parses a Google Cloud Service Account JSON file from disk.
    pub fn from_file(path: &str) -> anyhow::Result<Self> {
        let content = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("failed to read service account file {path}: {e}"))?;
        Self::from_json(&content)
    }

    /// Signs a compact RFC 7523 RS256 JWT assertion valid for 1 hour from `now_secs`.
    pub fn build_jwt_assertion(&self, scope: &str, now_secs: u64) -> anyhow::Result<String> {
        let header = match self.private_key_id.as_deref() {
            Some(kid) => serde_json::json!({
                "alg": "RS256",
                "typ": "JWT",
                "kid": kid,
            }),
            None => serde_json::json!({
                "alg": "RS256",
                "typ": "JWT",
            }),
        };
        let claims = serde_json::json!({
            "iss": self.client_email,
            "scope": scope,
            "aud": self.token_uri,
            "iat": now_secs,
            "exp": now_secs.saturating_add(3600),
        });

        let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header)?);
        let claims_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims)?);
        let signing_input = format!("{header_b64}.{claims_b64}");

        let digest = Sha256::digest(signing_input.as_bytes());
        let sig = self
            .private_key
            .sign(Pkcs1v15Sign::new::<Sha256>(), &digest)
            .map_err(|e| anyhow::anyhow!("RS256 JWT signing failed: {e}"))?;
        let sig_b64 = URL_SAFE_NO_PAD.encode(sig);
        Ok(format!("{signing_input}.{sig_b64}"))
    }
}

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

/// Manages cached default and per-agent RBM bearer tokens with proactive refresh margins,
/// singleflight async OAuth2 RS256 JWT token exchange, and immediate invalidation on HTTP 401.
pub struct OAuthTokenManager {
    default_token: RwLock<Option<CachedToken>>,
    agent_tokens: DashMap<String, CachedToken>,
    default_service_account: RwLock<Option<ServiceAccountKey>>,
    agent_service_accounts: DashMap<String, ServiceAccountKey>,
    refresh_locks: DashMap<String, Arc<tokio::sync::Mutex<()>>>,
    scope: String,
    refresh_margin: Duration,
    credentials_file: Option<String>,
    credentials_json: Option<String>,
    credentials_configured: bool,
}

impl fmt::Debug for OAuthTokenManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let has_default = self
            .default_token
            .read()
            .map(|g| g.is_some())
            .unwrap_or(false);
        let has_sa = self
            .default_service_account
            .read()
            .map(|g| g.is_some())
            .unwrap_or(false);
        f.debug_struct("OAuthTokenManager")
            .field("has_default_token", &has_default)
            .field("has_default_service_account", &has_sa)
            .field("agent_override_count", &self.agent_tokens.len())
            .field("agent_sa_count", &self.agent_service_accounts.len())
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
            default_service_account: RwLock::new(None),
            agent_service_accounts: DashMap::new(),
            refresh_locks: DashMap::new(),
            scope: DEFAULT_RBM_SCOPE.to_string(),
            refresh_margin: DEFAULT_REFRESH_MARGIN,
            credentials_file: None,
            credentials_json: None,
            credentials_configured: false,
        }
    }

    /// Creates a manager pre-configured with a Google Service Account JSON payload.
    pub fn from_service_account_json(json_str: &str) -> anyhow::Result<Self> {
        let sa = ServiceAccountKey::from_json(json_str)?;
        let mut mgr = Self::new();
        *mgr.default_service_account
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Some(sa);
        mgr.credentials_configured = true;
        Ok(mgr)
    }

    /// Loads credential configuration strictly from environment variables:
    /// - `RBM_ACCESS_TOKEN`: seeds the default cached token with [`DEFAULT_TOKEN_TTL`].
    /// - `RBM_CREDENTIALS_FILE`: parses a Google Service Account JSON file for RS256 exchange.
    /// - `RBM_CREDENTIALS_JSON`: parses inline Google Service Account JSON for RS256 exchange.
    /// - `RBM_OAUTH_SCOPE`: optional OAuth2 scope override.
    pub fn from_env() -> Self {
        let mut mgr = Self::new();

        if let Ok(scope) = std::env::var("RBM_OAUTH_SCOPE") {
            let trimmed = scope.trim();
            if !trimmed.is_empty() {
                mgr.scope = trimmed.to_owned();
            }
        }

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
                match ServiceAccountKey::from_file(trimmed) {
                    Ok(sa) => {
                        *mgr.default_service_account
                            .write()
                            .unwrap_or_else(|e| e.into_inner()) = Some(sa);
                        mgr.credentials_configured = true;
                    }
                    Err(err) => {
                        tracing::error!(path = trimmed, error = %err, "failed to load RBM_CREDENTIALS_FILE");
                    }
                }
            }
        }

        if let Ok(json) = std::env::var("RBM_CREDENTIALS_JSON") {
            let trimmed = json.trim();
            if !trimmed.is_empty() {
                mgr.credentials_json = Some(trimmed.to_owned());
                match ServiceAccountKey::from_json(trimmed) {
                    Ok(sa) => {
                        *mgr.default_service_account
                            .write()
                            .unwrap_or_else(|e| e.into_inner()) = Some(sa);
                        mgr.credentials_configured = true;
                    }
                    Err(err) => {
                        tracing::error!(error = %err, "failed to parse RBM_CREDENTIALS_JSON");
                    }
                }
            }
        }

        mgr
    }

    /// Registers a per-agent Google Service Account JSON credential.
    pub fn register_agent_service_account(
        &self,
        agent_gw_id: &str,
        json_str: &str,
    ) -> anyhow::Result<()> {
        let sa = ServiceAccountKey::from_json(json_str)?;
        self.agent_service_accounts
            .insert(agent_gw_id.to_owned(), sa);
        Ok(())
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
        self.agent_tokens
            .insert(agent_gw_id.to_owned(), CachedToken { token, expires_at });
    }

    /// Stores the default fallback token with the given TTL.
    pub fn register_default_token(&self, token: String, ttl: Duration) {
        let expires_at = Instant::now() + ttl;
        let mut guard = self
            .default_token
            .write()
            .unwrap_or_else(|e| e.into_inner());
        *guard = Some(CachedToken { token, expires_at });
    }

    /// Returns a fresh cached token if available.
    ///
    /// Checks the per-agent override first (when `agent_gw_id` is `Some`), then falls back
    /// to the default token (unless an explicit per-agent override/SA exists and is stale).
    pub fn get_token(&self, agent_gw_id: Option<&str>) -> Option<String> {
        if let Some(id) = agent_gw_id {
            if let Some(entry) = self.agent_tokens.get(id) {
                return self.is_fresh(&entry).then(|| entry.token.clone());
            }
            if self.agent_service_accounts.contains_key(id) {
                return None;
            }
        }

        let guard = self
            .default_token
            .read()
            .unwrap_or_else(|e| e.into_inner());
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

    /// Returns a fresh cached token or performs a singleflight RFC 7523 RS256 JWT token exchange
    /// against the configured Service Account's `token_uri`.
    ///
    /// Returns `Ok(None)` when no credentials are configured (e.g. local mock testing).
    pub async fn get_or_refresh_async(
        &self,
        agent_gw_id: Option<&str>,
    ) -> anyhow::Result<Option<String>> {
        if let Some(token) = self.get_token(agent_gw_id) {
            return Ok(Some(token));
        }

        let (scope_key, sa_opt, is_agent_scoped) = if let Some(id) = agent_gw_id {
            if let Some(sa) = self.agent_service_accounts.get(id) {
                (id.to_owned(), Some(sa.clone()), true)
            } else {
                let default_sa = self
                    .default_service_account
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                (String::new(), default_sa, false)
            }
        } else {
            let default_sa = self
                .default_service_account
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            (String::new(), default_sa, false)
        };

        let Some(sa) = sa_opt else {
            return Ok(None);
        };

        // Singleflight mutex per credential scope prevents refresh stampedes.
        let lock = self
            .refresh_locks
            .entry(scope_key.clone())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone();
        let _guard = lock.lock().await;

        // Double-checked read after acquiring the singleflight lock.
        if let Some(token) = self.get_token(agent_gw_id) {
            return Ok(Some(token));
        }

        let (token, ttl) = exchange_service_account_token(&sa, &self.scope).await?;
        if is_agent_scoped {
            self.register_agent_token(&scope_key, token.clone(), ttl);
        } else {
            self.register_default_token(token.clone(), ttl);
        }
        Ok(Some(token))
    }

    /// Removes the cached token for `agent_gw_id` (or the default token when `None`) so the
    /// next lookup triggers an immediate refresh.
    pub fn invalidate_on_401(&self, agent_gw_id: Option<&str>) {
        match agent_gw_id {
            Some(id) => {
                if self.agent_tokens.remove(id).is_none()
                    && !self.agent_service_accounts.contains_key(id)
                {
                    let mut guard = self
                        .default_token
                        .write()
                        .unwrap_or_else(|e| e.into_inner());
                    *guard = None;
                }
            }
            None => {
                let mut guard = self
                    .default_token
                    .write()
                    .unwrap_or_else(|e| e.into_inner());
                *guard = None;
            }
        }
    }

    /// Returns `true` if any valid credential/service account was loaded or any token is cached.
    pub fn has_credentials_configured(&self) -> bool {
        if self.credentials_configured
            || !self.agent_tokens.is_empty()
            || !self.agent_service_accounts.is_empty()
        {
            return true;
        }
        let has_default_tok = self
            .default_token
            .read()
            .map(|g| g.is_some())
            .unwrap_or(false);
        let has_default_sa = self
            .default_service_account
            .read()
            .map(|g| g.is_some())
            .unwrap_or(false);
        has_default_tok || has_default_sa
    }
}

async fn exchange_service_account_token(
    sa: &ServiceAccountKey,
    scope: &str,
) -> anyhow::Result<(String, Duration)> {
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| anyhow::anyhow!("system clock before UNIX_EPOCH"))?
        .as_secs();
    let assertion = sa.build_jwt_assertion(scope, now_secs)?;
    let form_body = format!(
        "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion={assertion}"
    );
    let (status, resp_bytes) = tls::simple_https_request(
        Method::POST,
        &sa.token_uri,
        &[("content-type", "application/x-www-form-urlencoded")],
        Bytes::from(form_body),
        TOKEN_EXCHANGE_TIMEOUT,
    )
    .await?;

    if !status.is_success() {
        anyhow::bail!(
            "OAuth2 token exchange failed with HTTP {} from {}",
            status.as_u16(),
            sa.token_uri
        );
    }

    let parsed: TokenExchangeResponse = serde_json::from_slice(&resp_bytes)
        .map_err(|e| anyhow::anyhow!("invalid OAuth2 token response JSON: {e}"))?;
    let tok = parsed.access_token.trim().to_string();
    if tok.is_empty() {
        anyhow::bail!("OAuth2 token response contained empty access_token");
    }
    let ttl = Duration::from_secs(parsed.expires_in.unwrap_or(3600).max(60));
    Ok((tok, ttl))
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use http_body_util::{BodyExt, Full};
    use hyper::body::Incoming;
    use hyper::service::service_fn;
    use hyper::{Request, Response, StatusCode};
    use hyper_util::rt::TokioIo;
    use rsa::pkcs8::{EncodePrivateKey, LineEnding};
    use rsa::RsaPublicKey;
    use tokio::net::TcpListener;

    use super::*;

    struct TestRng(u64);
    impl rsa::rand_core::RngCore for TestRng {
        fn next_u32(&mut self) -> u32 {
            self.next_u64() as u32
        }
        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            for chunk in dest.chunks_mut(8) {
                let b = self.next_u64().to_le_bytes();
                chunk.copy_from_slice(&b[..chunk.len()]);
            }
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rsa::rand_core::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }
    impl rsa::rand_core::CryptoRng for TestRng {}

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

    #[tokio::test]
    async fn service_account_rs256_jwt_exchange_and_singleflight_dedup() {
        let mut rng = TestRng(0xCAFE_BABE_1234_5678);
        let priv_key = RsaPrivateKey::new(&mut rng, 2048).expect("rsa2048");
        let pub_key = RsaPublicKey::from(&priv_key);
        let pem = priv_key.to_pkcs8_pem(LineEnding::LF).expect("pkcs8 pem");

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let exchange_hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&exchange_hits);
        let pub_srv = pub_key.clone();

        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let hits = Arc::clone(&hits_srv);
                let pk = pub_srv.clone();
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let hits = Arc::clone(&hits);
                        let pk = pk.clone();
                        async move {
                            let body = req.into_body().collect().await.unwrap().to_bytes();
                            let body_str = std::str::from_utf8(&body).unwrap();
                            let assertion = body_str
                                .split('&')
                                .find_map(|kv| kv.strip_prefix("assertion="))
                                .expect("assertion form param");
                            // Verify RS256 signature using public key
                            let parts: Vec<&str> = assertion.split('.').collect();
                            assert_eq!(parts.len(), 3);
                            let signing_input = format!("{}.{}", parts[0], parts[1]);
                            let sig = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
                            let digest = Sha256::digest(signing_input.as_bytes());
                            pk.verify(Pkcs1v15Sign::new::<Sha256>(), &digest, &sig)
                                .expect("valid RS256 assertion signature");

                            tokio::time::sleep(Duration::from_millis(30)).await;
                            let n = hits.fetch_add(1, Ordering::SeqCst) + 1;
                            let resp = format!(
                                r#"{{"access_token":"ya29.mock-token-{n}","expires_in":3600,"token_type":"Bearer"}}"#
                            );
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header("content-type", "application/json")
                                    .body(Full::new(Bytes::from(resp)))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let sa_json = serde_json::json!({
            "type": "service_account",
            "client_email": "rbm-agent@demo.iam.gserviceaccount.com",
            "private_key_id": "key-42",
            "private_key": pem.as_str(),
            "token_uri": format!("http://{addr}/token"),
        })
        .to_string();

        let mgr = Arc::new(OAuthTokenManager::from_service_account_json(&sa_json).unwrap());
        assert!(mgr.has_credentials_configured());

        // Launch 8 concurrent token fetches -> singleflight must perform exactly 1 HTTP exchange!
        let mut handles = Vec::new();
        for _ in 0..8 {
            let m = Arc::clone(&mgr);
            handles.push(tokio::spawn(async move {
                m.get_or_refresh_async(None).await.unwrap().unwrap()
            }));
        }
        let mut tokens = Vec::new();
        for h in handles {
            tokens.push(h.await.unwrap());
        }
        assert_eq!(exchange_hits.load(Ordering::SeqCst), 1);
        assert!(tokens.iter().all(|t| t == "ya29.mock-token-1"));

        // 401 invalidation triggers exactly 1 new exchange.
        mgr.invalidate_on_401(None);
        let refreshed = mgr.get_or_refresh_async(None).await.unwrap().unwrap();
        assert_eq!(refreshed, "ya29.mock-token-2");
        assert_eq!(exchange_hits.load(Ordering::SeqCst), 2);
    }
}
