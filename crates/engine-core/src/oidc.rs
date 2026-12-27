//! Cloud Pub/Sub Push OIDC RS256 JWT validation using locally cached JWKS.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use dashmap::DashMap;
use rsa::pkcs1v15::Pkcs1v15Sign;
use rsa::{BigUint, RsaPublicKey};
use serde::Deserialize;
use sha2::{Digest, Sha256};

/// Configuration for verifying incoming Cloud Pub/Sub Push OIDC JWTs.
#[derive(Debug, Clone)]
pub struct OidcConfig {
    pub expected_issuers: Vec<String>,
    pub expected_audience: String,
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
            clock_skew_secs: 60,
        }
    }
}

/// Verified claims extracted from an OIDC JWT.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct OidcClaims {
    pub iss: String,
    pub aud: String,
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
    TokenExpired,
    TokenNotYetValid,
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
            Self::TokenExpired => write!(f, "JWT has expired"),
            Self::TokenNotYetValid => write!(f, "JWT is not yet valid"),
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

    /// Parses and caches RSA keys from a JWKS JSON document.
    pub fn load_jwks_json(&self, jwks_json: &str) -> Result<usize, OidcError> {
        let doc: JwksDocument =
            serde_json::from_str(jwks_json).map_err(|e| OidcError::InvalidJwks(e.to_string()))?;
        let mut loaded = 0usize;
        for key in doc.keys {
            if key.kty != "RSA" {
                continue;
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
            self.keys.insert(kid, pub_key);
            loaded += 1;
        }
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

    /// Extracts and validates an `Authorization: Bearer <jwt>` header against current wall time.
    pub fn verify_bearer_header(&self, header_value: Option<&str>) -> Result<OidcClaims, OidcError> {
        let raw = header_value.ok_or(OidcError::MissingBearerToken)?.trim();
        let token = raw
            .strip_prefix("Bearer ")
            .or_else(|| raw.strip_prefix("bearer "))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or(OidcError::MissingBearerToken)?;
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.verify_jwt(token, now_secs)
    }

    /// Verifies a raw compact JWT string against `now_secs` (Unix epoch seconds).
    pub fn verify_jwt(&self, token: &str, now_secs: u64) -> Result<OidcClaims, OidcError> {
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
        let kid = header.kid.ok_or_else(|| OidcError::UnknownKeyId(String::new()))?;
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
        if claims.aud != self.config.expected_audience {
            return Err(OidcError::InvalidAudience(claims.aud));
        }
        let skew = self.config.clock_skew_secs;
        if now_secs > claims.exp.saturating_add(skew) {
            return Err(OidcError::TokenExpired);
        }
        if let Some(nbf) = claims.nbf {
            if now_secs.saturating_add(skew) < nbf {
                return Err(OidcError::TokenNotYetValid);
            }
        }

        Ok(claims)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsa::traits::PublicKeyParts;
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
            r#"{{"keys":[{{"kid":"kid-1","kty":"RSA","alg":"RS256","n":"{n_b64}","e":"{e_b64}"}}]}}"#
        );

        let verifier = OidcVerifier::new(OidcConfig::for_google("https://engine.example/v1/webhooks/rbm"));
        assert_eq!(verifier.load_jwks_json(&jwks).unwrap(), 1);
        assert_eq!(verifier.key_count(), 1);

        let now = 1_700_000_000u64;
        let header = r#"{"alg":"RS256","typ":"JWT","kid":"kid-1"}"#;
        let payload = serde_json::json!({
            "iss": "https://accounts.google.com",
            "aud": "https://engine.example/v1/webhooks/rbm",
            "exp": now + 300,
            "nbf": now - 10,
            "email": "pubsub@example.iam.gserviceaccount.com",
            "email_verified": true
        })
        .to_string();

        let token = sign_rs256(&priv_key, header, &payload);
        let claims = verifier.verify_jwt(&token, now).expect("valid jwt");
        assert_eq!(claims.aud, "https://engine.example/v1/webhooks/rbm");
        assert_eq!(claims.email_verified, Some(true));

        // Expired token rejected
        assert_eq!(
            verifier.verify_jwt(&token, now + 500),
            Err(OidcError::TokenExpired)
        );

        // Wrong audience rejected
        let bad_aud_payload = serde_json::json!({
            "iss": "https://accounts.google.com",
            "aud": "https://wrong.example/webhook",
            "exp": now + 300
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

        // Unknown kid rejected
        let bad_kid = sign_rs256(&priv_key, r#"{"alg":"RS256","kid":"missing"}"#, &payload);
        assert_eq!(
            verifier.verify_jwt(&bad_kid, now),
            Err(OidcError::UnknownKeyId("missing".to_string()))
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
