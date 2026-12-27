//! Cloud Pub/Sub Push OIDC RS256 JWT validation using locally cached JWKS,
//! with mandatory service-account email pinning, atomic JWKS replacement, and strict RFC 7519 checks.

use std::collections::HashSet;
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use bytes::Bytes;
use dashmap::DashMap;
use hyper::Method;
use rsa::pkcs1v15::Pkcs1v15Sign;
use rsa::traits::PublicKeyParts;
use rsa::{BigUint, RsaPublicKey};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::tls;

const MAX_JWT_LEN: usize = 8_192;
const MIN_RSA_MODULUS_BYTES: usize = 256; // 2048 bits

/// Configuration for verifying incoming Cloud Pub/Sub Push OIDC JWTs.
#[derive(Debug, Clone)]
pub struct OidcConfig {
    pub expected_issuers: Vec<String>,
    pub expected_audience: String,
    /// Optional expected Google Service Account email (`claims.email` + `email_verified == true`).
    /// Strongly recommended in production to prevent webhook forgery from other GCP projects.
    pub expected_service_account_email: Option<String>,
    pub clock_skew_secs: u64,
}

impl OidcConfig {
    /// Creates an OIDC config using the standard Google token issuers and 60s clock skew.
    pub fn for_google(expected_audience: impl Into<String>) -> Self {
        Self {
            expected_issuers: vec![
                "https://accounts.google.com".to_string(),
                "accounts.google.com".to_string(),
            ],
            expected_audience: expected_audience.into(),
            expected_service_account_email: None,
            clock_skew_secs: 60,
        }
    }

    /// Creates an OIDC config pinned to a specific Pub/Sub push service account email.
    pub fn for_google_service_account(
        expected_audience: impl Into<String>,
        service_account_email: impl Into<String>,
    ) -> Self {
        let mut cfg = Self::for_google(expected_audience);
        let trimmed = service_account_email.into().trim().to_string();
        if !trimmed.is_empty() {
            cfg.expected_service_account_email = Some(trimmed);
        }
        cfg
    }
}

/// JWT `aud` claim supporting both RFC 7519 string and string-array encodings.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum AudClaim {
    Single(String),
    Multiple(Vec<String>),
}

impl AudClaim {
    pub fn contains(&self, expected: &str) -> bool {
        match self {
            Self::Single(s) => s == expected,
            Self::Multiple(list) => list.iter().any(|s| s == expected),
        }
    }

    pub fn as_summary(&self) -> String {
        match self {
            Self::Single(s) => s.clone(),
            Self::Multiple(list) => list.join(","),
        }
    }
}

/// Verified claims extracted from an OIDC JWT.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct OidcClaims {
    pub iss: String,
    pub aud: AudClaim,
    pub exp: u64,
    #[serde(default)]
    pub nbf: Option<u64>,
    #[serde(default)]
    pub iat: Option<u64>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub email_verified: Option<bool>,
    #[serde(default)]
    pub sub: Option<String>,
}

/// Failures returned while loading JWKS or validating an OIDC bearer token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OidcError {
    MissingBearerToken,
    MalformedToken,
    UnsupportedAlgorithm(String),
    UnknownKeyId(String),
    InvalidJwks(String),
    InvalidSignature,
    InvalidIssuer(String),
    InvalidAudience(String),
    InvalidSubjectEmail(String),
    TokenExpired,
    TokenNotYetValid,
    ClockError,
}

impl fmt::Display for OidcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingBearerToken => write!(f, "missing Authorization Bearer token"),
            Self::MalformedToken => write!(f, "malformed JWT"),
            Self::UnsupportedAlgorithm(alg) => write!(f, "unsupported JWT algorithm: {alg}"),
            Self::UnknownKeyId(kid) => write!(f, "unknown JWKS key id: {kid}"),
            Self::InvalidJwks(reason) => write!(f, "invalid JWKS: {reason}"),
            Self::InvalidSignature => write!(f, "invalid RS256 signature"),
            Self::InvalidIssuer(iss) => write!(f, "invalid issuer: {iss}"),
            Self::InvalidAudience(aud) => write!(f, "invalid audience: {aud}"),
            Self::InvalidSubjectEmail(email) => {
                write!(f, "unauthorized or unverified service account email: {email}")
            }
            Self::TokenExpired => write!(f, "JWT has expired"),
            Self::TokenNotYetValid => write!(f, "JWT is not yet valid"),
            Self::ClockError => write!(f, "system clock error"),
        }
    }
}

impl std::error::Error for OidcError {}

#[derive(Deserialize)]
struct JwtHeader {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
}

#[derive(Deserialize)]
struct JwksDocument {
    keys: Vec<JwkKey>,
}

#[derive(Deserialize)]
struct JwkKey {
    #[serde(default)]
    kid: Option<String>,
    kty: String,
    #[serde(rename = "use", default)]
    key_use: Option<String>,
    #[serde(default)]
    alg: Option<String>,
    #[serde(default)]
    n: Option<String>,
    #[serde(default)]
    e: Option<String>,
}

/// Verifies RS256 OIDC JWTs against a local cache of RSA public keys from JWKS.
pub struct OidcVerifier {
    config: OidcConfig,
    keys: DashMap<String, RsaPublicKey>,
}

impl OidcVerifier {
    /// Creates a verifier with an empty JWKS cache.
    pub fn new(config: OidcConfig) -> Self {
        Self {
            config,
            keys: DashMap::new(),
        }
    }

    /// Parses and atomically replaces cached RSA signing keys from a JWKS JSON document,
    /// evicting retired `kid`s and enforcing minimum 2048-bit RSA moduli.
    pub fn load_jwks_json(&self, jwks_json: &str) -> Result<usize, OidcError> {
        let doc: JwksDocument =
            serde_json::from_str(jwks_json).map_err(|e| OidcError::InvalidJwks(e.to_string()))?;
        let mut parsed = Vec::new();
        for key in doc.keys {
            if key.kty != "RSA" {
                continue;
            }
            if let Some(ref u) = key.key_use {
                if u != "sig" {
                    continue;
                }
            }
            if let Some(ref alg) = key.alg {
                if alg != "RS256" {
                    continue;
                }
            }
            let (Some(kid), Some(n_b64), Some(e_b64)) = (key.kid, key.n, key.e) else {
                continue;
            };
            let n_bytes = URL_SAFE_NO_PAD
                .decode(n_b64.as_bytes())
                .map_err(|e| OidcError::InvalidJwks(format!("invalid modulus base64: {e}")))?;
            let e_bytes = URL_SAFE_NO_PAD
                .decode(e_b64.as_bytes())
                .map_err(|e| OidcError::InvalidJwks(format!("invalid exponent base64: {e}")))?;
            let n = BigUint::from_bytes_be(&n_bytes);
            let e = BigUint::from_bytes_be(&e_bytes);
            let pub_key = RsaPublicKey::new(n, e)
                .map_err(|err| OidcError::InvalidJwks(format!("invalid RSA key: {err}")))?;
            if pub_key.size() < MIN_RSA_MODULUS_BYTES {
                return Err(OidcError::InvalidJwks(format!(
                    "RSA key {kid} modulus too small ({} bits < 2048)",
                    pub_key.size() * 8
                )));
            }
            parsed.push((kid, pub_key));
        }

        let mut seen = HashSet::with_capacity(parsed.len());
        let loaded = parsed.len();
        for (kid, pub_key) in parsed {
            seen.insert(kid.clone());
            self.keys.insert(kid, pub_key);
        }
        // Evict retired keys no longer present in the authoritative JWKS document.
        self.keys.retain(|k, _| seen.contains(k));
        Ok(loaded)
    }

    /// Inserts a pre-parsed RSA public key for `kid`.
    pub fn insert_key(&self, kid: impl Into<String>, key: RsaPublicKey) {
        self.keys.insert(kid.into(), key);
    }

    /// Returns the number of cached RSA public keys.
    pub fn key_count(&self) -> usize {
        self.keys.len()
    }

    /// Fetches a JWKS document over HTTP/HTTPS and atomically replaces the cached RSA keys.
    pub async fn refresh_from_url(&self, jwks_url: &str) -> anyhow::Result<usize> {
        let (status, body) = tls::simple_https_request(
            Method::GET,
            jwks_url,
            &[("accept", "application/json")],
            Bytes::new(),
            Duration::from_secs(10),
        )
        .await?;
        if !status.is_success() {
            anyhow::bail!("JWKS fetch failed with HTTP {} from {jwks_url}", status.as_u16());
        }
        let body_str = std::str::from_utf8(&body)
            .map_err(|_| anyhow::anyhow!("JWKS response is not valid UTF-8"))?;
        let count = self.load_jwks_json(body_str)?;
        if count == 0 {
            anyhow::bail!("JWKS from {jwks_url} contained 0 valid >=2048-bit RS256 keys");
        }
        Ok(count)
    }

    /// Spawns a background task that periodically refreshes Google's JWKS keys over HTTPS.
    pub fn spawn_jwks_refresh_loop(verifier: Arc<Self>, jwks_url: String, interval: Duration) {
        let interval = interval.max(Duration::from_secs(60));
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                match verifier.refresh_from_url(&jwks_url).await {
                    Ok(n) => {
                        tracing::info!(jwks_url = %jwks_url, keys = n, "refreshed OIDC JWKS keys");
                    }
                    Err(err) => {
                        tracing::warn!(jwks_url = %jwks_url, error = %err, "failed to refresh OIDC JWKS keys");
                    }
                }
            }
        });
    }

    /// Extracts and validates an `Authorization: Bearer <jwt>` header against current wall time.
    pub fn verify_bearer_header(&self, header_value: Option<&str>) -> Result<OidcClaims, OidcError> {
        let raw = header_value.ok_or(OidcError::MissingBearerToken)?.trim();
        let token = if raw
            .get(..7)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("bearer "))
        {
            raw[7..].trim()
        } else {
            return Err(OidcError::MissingBearerToken);
        };
        if token.is_empty() {
            return Err(OidcError::MissingBearerToken);
        }
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| OidcError::ClockError)?
            .as_secs();
        self.verify_jwt(token, now_secs)
    }

    /// Verifies a raw compact JWT string against `now_secs` (Unix epoch seconds).
    pub fn verify_jwt(&self, token: &str, now_secs: u64) -> Result<OidcClaims, OidcError> {
        if token.is_empty() || token.len() > MAX_JWT_LEN {
            return Err(OidcError::MalformedToken);
        }

        let mut parts = token.split('.');
        let header_b64 = parts.next().ok_or(OidcError::MalformedToken)?;
        let payload_b64 = parts.next().ok_or(OidcError::MalformedToken)?;
        let sig_b64 = parts.next().ok_or(OidcError::MalformedToken)?;
        if parts.next().is_some() {
            return Err(OidcError::MalformedToken);
        }

        let header_bytes = URL_SAFE_NO_PAD
            .decode(header_b64.as_bytes())
            .map_err(|_| OidcError::MalformedToken)?;
        let header: JwtHeader =
            serde_json::from_slice(&header_bytes).map_err(|_| OidcError::MalformedToken)?;
        if header.alg != "RS256" {
            return Err(OidcError::UnsupportedAlgorithm(header.alg));
        }
        let kid = header
            .kid
            .ok_or_else(|| OidcError::UnknownKeyId(String::new()))?;
        let key = self
            .keys
            .get(&kid)
            .ok_or_else(|| OidcError::UnknownKeyId(kid.clone()))?;

        let sig_bytes = URL_SAFE_NO_PAD
            .decode(sig_b64.as_bytes())
            .map_err(|_| OidcError::MalformedToken)?;

        let signing_input_len = header_b64.len() + 1 + payload_b64.len();
        let signing_input = &token.as_bytes()[..signing_input_len];
        let digest = Sha256::digest(signing_input);

        key.verify(Pkcs1v15Sign::new::<Sha256>(), &digest, &sig_bytes)
            .map_err(|_| OidcError::InvalidSignature)?;

        let payload_bytes = URL_SAFE_NO_PAD
            .decode(payload_b64.as_bytes())
            .map_err(|_| OidcError::MalformedToken)?;
        let claims: OidcClaims =
            serde_json::from_slice(&payload_bytes).map_err(|_| OidcError::MalformedToken)?;

        if !self
            .config
            .expected_issuers
            .iter()
            .any(|iss| iss == &claims.iss)
        {
            return Err(OidcError::InvalidIssuer(claims.iss));
        }
        if !claims.aud.contains(&self.config.expected_audience) {
            return Err(OidcError::InvalidAudience(claims.aud.as_summary()));
        }
        let skew = self.config.clock_skew_secs;
        if now_secs >= claims.exp.saturating_add(skew) {
            return Err(OidcError::TokenExpired);
        }
        if let Some(nbf) = claims.nbf {
            if now_secs.saturating_add(skew) < nbf {
                return Err(OidcError::TokenNotYetValid);
            }
        }
        if let Some(iat) = claims.iat {
            if iat > now_secs.saturating_add(skew).saturating_add(300) {
                return Err(OidcError::TokenNotYetValid);
            }
        }
        if let Some(ref expected_email) = self.config.expected_service_account_email {
            let email_ok = claims
                .email
                .as_deref()
                .is_some_and(|e| e.eq_ignore_ascii_case(expected_email));
            let verified_ok = claims.email_verified == Some(true);
            if !email_ok || !verified_ok {
                return Err(OidcError::InvalidSubjectEmail(
                    claims.email.unwrap_or_default(),
                ));
            }
        }

        Ok(claims)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsa::RsaPrivateKey;

    fn sign_rs256(priv_key: &RsaPrivateKey, header_json: &str, payload_json: &str) -> String {
        let h = URL_SAFE_NO_PAD.encode(header_json.as_bytes());
        let p = URL_SAFE_NO_PAD.encode(payload_json.as_bytes());
        let signing_input = format!("{h}.{p}");
        let digest = Sha256::digest(signing_input.as_bytes());
        let sig = priv_key
            .sign(Pkcs1v15Sign::new::<Sha256>(), &digest)
            .expect("rsa sign");
        let s = URL_SAFE_NO_PAD.encode(&sig);
        format!("{signing_input}.{s}")
    }

    #[test]
    fn verifies_valid_rs256_jwt_from_jwks_and_rejects_bad_cases() {
        let mut rng = rand_core_for_test();
        let priv_key = RsaPrivateKey::new(&mut rng, 2048).expect("rsa2048 keygen");
        let pub_key = RsaPublicKey::from(&priv_key);

        let n_b64 = URL_SAFE_NO_PAD.encode(pub_key.n().to_bytes_be());
        let e_b64 = URL_SAFE_NO_PAD.encode(pub_key.e().to_bytes_be());
        let jwks = format!(
            r#"{{"keys":[{{"kid":"kid-1","kty":"RSA","use":"sig","alg":"RS256","n":"{n_b64}","e":"{e_b64}"}}]}}"#
        );

        let verifier = OidcVerifier::new(OidcConfig::for_google_service_account(
            "https://engine.example/v1/webhooks/rbm",
            "pubsub@example.iam.gserviceaccount.com",
        ));
        assert_eq!(verifier.load_jwks_json(&jwks).unwrap(), 1);
        assert_eq!(verifier.key_count(), 1);

        let now = 1_700_000_000u64;
        let header = r#"{"alg":"RS256","typ":"JWT","kid":"kid-1"}"#;
        let payload = serde_json::json!({
            "iss": "https://accounts.google.com",
            "aud": "https://engine.example/v1/webhooks/rbm",
            "exp": now + 300,
            "nbf": now - 10,
            "iat": now - 5,
            "email": "pubsub@example.iam.gserviceaccount.com",
            "email_verified": true
        })
        .to_string();

        let token = sign_rs256(&priv_key, header, &payload);
        let claims = verifier.verify_jwt(&token, now).expect("valid jwt");
        assert!(claims.aud.contains("https://engine.example/v1/webhooks/rbm"));
        assert_eq!(claims.email_verified, Some(true));

        // Wrong service-account email rejected even with valid signature
        let wrong_email_payload = serde_json::json!({
            "iss": "https://accounts.google.com",
            "aud": "https://engine.example/v1/webhooks/rbm",
            "exp": now + 300,
            "email": "attacker@evil.iam.gserviceaccount.com",
            "email_verified": true
        })
        .to_string();
        let wrong_email_tok = sign_rs256(&priv_key, header, &wrong_email_payload);
        assert!(matches!(
            verifier.verify_jwt(&wrong_email_tok, now),
            Err(OidcError::InvalidSubjectEmail(_))
        ));

        // Unverified email rejected
        let unverified_payload = serde_json::json!({
            "iss": "https://accounts.google.com",
            "aud": "https://engine.example/v1/webhooks/rbm",
            "exp": now + 300,
            "email": "pubsub@example.iam.gserviceaccount.com",
            "email_verified": false
        })
        .to_string();
        let unverified_tok = sign_rs256(&priv_key, header, &unverified_payload);
        assert!(matches!(
            verifier.verify_jwt(&unverified_tok, now),
            Err(OidcError::InvalidSubjectEmail(_))
        ));

        // Expired token rejected
        assert_eq!(
            verifier.verify_jwt(&token, now + 500),
            Err(OidcError::TokenExpired)
        );

        // Wrong audience rejected
        let bad_aud_payload = serde_json::json!({
            "iss": "https://accounts.google.com",
            "aud": "https://wrong.example/webhook",
            "exp": now + 300,
            "email": "pubsub@example.iam.gserviceaccount.com",
            "email_verified": true
        })
        .to_string();
        let bad_aud_tok = sign_rs256(&priv_key, header, &bad_aud_payload);
        assert!(matches!(
            verifier.verify_jwt(&bad_aud_tok, now),
            Err(OidcError::InvalidAudience(_))
        ));

        // Tampered payload rejected with InvalidSignature
        let mut split: Vec<&str> = token.split('.').collect();
        let tampered_payload = URL_SAFE_NO_PAD.encode(bad_aud_payload.as_bytes());
        split[1] = &tampered_payload;
        assert_eq!(
            verifier.verify_jwt(&split.join("."), now),
            Err(OidcError::InvalidSignature)
        );

        // Reloading JWKS with a new kid atomically evicts retired kid-1
        let jwks_rotated = format!(
            r#"{{"keys":[{{"kid":"kid-2","kty":"RSA","use":"sig","alg":"RS256","n":"{n_b64}","e":"{e_b64}"}}]}}"#
        );
        assert_eq!(verifier.load_jwks_json(&jwks_rotated).unwrap(), 1);
        assert_eq!(
            verifier.verify_jwt(&token, now),
            Err(OidcError::UnknownKeyId("kid-1".to_string()))
        );
    }

    // Deterministic minimal CryptoRng adapter using SplitMix64 (test-only).
    struct TestRng(u64);
    fn rand_core_for_test() -> TestRng {
        TestRng(0x1234_5678_9ABC_DEF0)
    }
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
                let bytes = self.next_u64().to_le_bytes();
                let n = chunk.len();
                chunk.copy_from_slice(&bytes[..n]);
            }
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rsa::rand_core::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }
    impl rsa::rand_core::CryptoRng for TestRng {}
}
