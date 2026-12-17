use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use pingora_http::RequestHeader;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use xenon_config::RouteAuthConfig;

fn is_allowed_hmac_alg(alg: Algorithm) -> bool {
    matches!(alg, Algorithm::HS256 | Algorithm::HS384 | Algorithm::HS512)
}

fn verify_sha256_api_key(candidate: &str, allowed_hashes: &[String]) -> bool {
    let mut hasher = Sha256::new();
    hasher.update(candidate.as_bytes());
    let digest = hex::encode(hasher.finalize());
    let digest_bytes = digest.as_bytes();
    allowed_hashes.iter().any(|expected| {
        let expected_norm = expected.trim().to_ascii_lowercase();
        let expected_bytes = expected_norm.as_bytes();
        expected_bytes.len() == digest_bytes.len() && digest_bytes.ct_eq(expected_bytes).into()
    })
}

/// Verify per-route authentication (API Key via header/Bearer or HS256/384/512 JWT Bearer token).
pub fn verify_route_auth(auth: &RouteAuthConfig, req: &RequestHeader) -> Result<(), &'static str> {
    if !auth.enabled || (auth.jwt_secret.is_none() && auth.api_keys.is_empty()) {
        return Ok(());
    }

    let bearer = req
        .headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer ").or_else(|| s.strip_prefix("bearer ")))
        .map(str::trim)
        .filter(|s| !s.is_empty());

    // 1. Check API key (custom header or Bearer token)
    if !auth.api_keys.is_empty() {
        let hdr_name = if auth.api_key_header.trim().is_empty() {
            "X-API-Key"
        } else {
            auth.api_key_header.as_str()
        };
        if let Some(raw_key) = req.headers.get(hdr_name).and_then(|v| v.to_str().ok()) {
            if verify_sha256_api_key(raw_key.trim(), &auth.api_keys) {
                return Ok(());
            }
        }
        if let Some(token) = bearer {
            if verify_sha256_api_key(token, &auth.api_keys) {
                return Ok(());
            }
        }
    }

    // 2. Check JWT Bearer token
    if let (Some(secret), Some(token)) = (&auth.jwt_secret, bearer) {
        let header = decode_header(token).map_err(|_| "Invalid JWT header")?;
        if !is_allowed_hmac_alg(header.alg) {
            return Err("Unsupported JWT algorithm");
        }
        let mut validation = Validation::new(header.alg);
        if let Some(iss) = auth.jwt_issuer.as_deref().filter(|s| !s.trim().is_empty()) {
            validation.set_issuer(&[iss]);
        }
        if let Some(aud) = auth.jwt_audience.as_deref().filter(|s| !s.trim().is_empty()) {
            validation.set_audience(&[aud]);
        } else {
            validation.validate_aud = false;
        }
        decode::<serde_json::Value>(
            token,
            &DecodingKey::from_secret(secret.as_bytes()),
            &validation,
        )
        .map_err(|_| "Invalid or expired JWT")?;
        return Ok(());
    }

    Err("Unauthorized")
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{encode, EncodingKey, Header};

    fn make_req(headers: &[(&str, &str)]) -> RequestHeader {
        let mut req = RequestHeader::build("GET", b"/api/protected", None).unwrap();
        for (k, v) in headers {
            req.insert_header(k.to_string(), v.to_string()).unwrap();
        }
        req
    }

    #[test]
    fn route_auth_verifies_api_key_and_jwt() {
        let mut h = Sha256::new();
        h.update(b"secret-key-123");
        let key_hash = hex::encode(h.finalize());

        let auth_cfg = RouteAuthConfig {
            enabled: true,
            jwt_secret: Some("super-secret-jwt-key-32-chars-min!".to_string()),
            jwt_issuer: Some("xenon".to_string()),
            jwt_audience: None,
            api_keys: vec![key_hash],
            api_key_header: "X-API-Key".to_string(),
        };

        // Missing credentials -> Err
        assert!(verify_route_auth(&auth_cfg, &make_req(&[])).is_err());

        // Valid API key -> Ok
        assert!(verify_route_auth(&auth_cfg, &make_req(&[("X-API-Key", "secret-key-123")])).is_ok());

        // Invalid API key -> Err
        assert!(verify_route_auth(&auth_cfg, &make_req(&[("X-API-Key", "wrong")])).is_err());

        // Valid JWT -> Ok
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let claims = serde_json::json!({
            "sub": "user-1",
            "iss": "xenon",
            "exp": now + 300,
        });
        let jwt = encode(
            &Header::new(Algorithm::HS256),
            &claims,
            &EncodingKey::from_secret(b"super-secret-jwt-key-32-chars-min!"),
        )
        .unwrap();
        assert!(verify_route_auth(
            &auth_cfg,
            &make_req(&[("Authorization", &format!("Bearer {jwt}"))])
        )
        .is_ok());

        // Expired JWT -> Err
        let expired_claims = serde_json::json!({
            "sub": "user-1",
            "iss": "xenon",
            "exp": 1000,
        });
        let expired_jwt = encode(
            &Header::new(Algorithm::HS256),
            &expired_claims,
            &EncodingKey::from_secret(b"super-secret-jwt-key-32-chars-min!"),
        )
        .unwrap();
        assert!(verify_route_auth(
            &auth_cfg,
            &make_req(&[("Authorization", &format!("Bearer {expired_jwt}"))])
        )
        .is_err());
    }
}
