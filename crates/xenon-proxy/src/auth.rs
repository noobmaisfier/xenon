use argon2::password_hash::{PasswordHash, PasswordVerifier};
use argon2::Argon2;
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use pingora_http::RequestHeader;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use xenon_config::RouteAuthConfig;

/// Case-insensitive `Basic ` scheme prefix (RFC 9110 schemes are case-insensitive).
fn strip_basic(header: &str) -> Option<&str> {
    header
        .get(..6)
        .filter(|prefix| prefix.eq_ignore_ascii_case("basic "))
        .map(|_| &header[6..])
}

/// Bounds concurrent Argon2id verifications so a distributed attack cannot
/// saturate the blocking pool and the CPU.
fn argon2_permits() -> &'static tokio::sync::Semaphore {
    static PERMITS: std::sync::OnceLock<tokio::sync::Semaphore> = std::sync::OnceLock::new();
    PERMITS.get_or_init(|| tokio::sync::Semaphore::new(4))
}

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

/// Decodes standard base64 (padding optional); `None` on invalid input.
fn decode_base64(input: &str) -> Option<String> {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut lookup = [255u8; 256];
    for (value, &byte) in TABLE.iter().enumerate() {
        lookup[byte as usize] = value as u8;
    }
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for byte in input.bytes() {
        if byte == b'=' || byte == b'\n' || byte == b'\r' {
            continue;
        }
        let value = lookup[byte as usize];
        if value == 255 {
            return None;
        }
        buffer = (buffer << 6) | value as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
        }
    }
    String::from_utf8(out).ok()
}

fn verify_password(hash: &str, password: &str) -> bool {
    PasswordHash::new(hash)
        .ok()
        .is_some_and(|parsed| Argon2::default().verify_password(password.as_bytes(), &parsed).is_ok())
}

/// A syntactically valid Argon2id hash used to equalise timing for unknown users.
const DUMMY_ARGON2_HASH: &str = "$argon2id$v=19$m=19456,t=2,p=1$rJrgCRNWRSAy10uStu1DAg$T/X9Rn2XEvJ1+LBRMH1k3QO5zCKupm5CuJL5v4pFJnc";

/// Async entry point: HTTP Basic verification (a full Argon2id hash) runs on
/// the blocking pool instead of stalling a Pingora worker thread.
pub async fn verify_route_auth_async(
    auth: &RouteAuthConfig,
    req: &RequestHeader,
) -> Result<(), &'static str> {
    if auth.enabled && !auth.basic_users.is_empty() {
        if let Some(encoded) = req
            .headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(strip_basic)
        {
            let Some((user, pass)) = decode_base64(encoded.trim()).and_then(|raw| {
                let (user, pass) = raw.split_once(':')?;
                Some((user.to_string(), pass.to_string()))
            }) else {
                return Err("Malformed basic credentials");
            };
            // Hash even for unknown users so timing does not reveal valid usernames.
            let known = auth.basic_users.iter().find(|entry| entry.username == user);
            // Hash even for unknown users so timing does not reveal valid
            // usernames; reuse a real hash's parameters when one is configured.
            let hash = known
                .map(|entry| entry.password_hash.clone())
                .or_else(|| auth.basic_users.first().map(|entry| entry.password_hash.clone()))
                .unwrap_or_else(|| DUMMY_ARGON2_HASH.to_string());
            let _permit = argon2_permits().acquire().await;
            let valid = tokio::task::spawn_blocking(move || verify_password(&hash, &pass))
                .await
                .unwrap_or(false);
            return if valid && known.is_some() {
                Ok(())
            } else {
                Err("Invalid basic credentials")
            };
        }
    }
    verify_route_auth(auth, req)
}

/// Verify per-route authentication (HTTP Basic, API Key via header/Bearer or HS256/384/512 JWT Bearer token).
pub fn verify_route_auth(auth: &RouteAuthConfig, req: &RequestHeader) -> Result<(), &'static str> {
    if !auth.enabled
        || (auth.jwt_secret.is_none() && auth.api_keys.is_empty() && auth.basic_users.is_empty())
    {
        return Ok(());
    }

    // 0. HTTP Basic (Argon2id hashes); falls through to the other methods when it fails.
    if !auth.basic_users.is_empty() {
        if let Some(encoded) = req
            .headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(strip_basic)
        {
            if let Some((user, pass)) = decode_base64(encoded.trim()).and_then(|raw| {
                let (user, pass) = raw.split_once(':')?;
                Some((user.to_string(), pass.to_string()))
            }) {
                let valid = auth.basic_users.iter().any(|entry| {
                    entry.username == user && verify_password(&entry.password_hash, &pass)
                });
                if valid {
                    return Ok(());
                }
            }
        }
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
            basic_users: vec![],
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

    #[test]
    fn route_auth_verifies_basic_credentials() {
        use argon2::password_hash::{PasswordHasher, SaltString};
        let salt = SaltString::encode_b64(b"saltysalt").unwrap();
        let hash = Argon2::default()
            .hash_password(b"s3cret", &salt)
            .unwrap()
            .to_string();
        let auth_cfg = RouteAuthConfig {
            enabled: true,
            basic_users: vec![xenon_config::BasicAuthUser {
                username: "alice".to_string(),
                password_hash: hash,
            }],
            ..Default::default()
        };

        let basic = |user: &str, pass: &str| {
            // base64 of "user:pass"
            let raw = format!("{user}:{pass}");
            let mut encoded = String::new();
            let table = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let bytes = raw.as_bytes();
            for chunk in bytes.chunks(3) {
                let b = [
                    chunk[0],
                    *chunk.get(1).unwrap_or(&0),
                    *chunk.get(2).unwrap_or(&0),
                ];
                let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
                for i in 0..4 {
                    if i <= chunk.len() {
                        encoded.push(table[((n >> (18 - 6 * i)) & 63) as usize] as char);
                    } else {
                        encoded.push('=');
                    }
                }
            }
            format!("Basic {encoded}")
        };

        assert!(verify_route_auth(&auth_cfg, &make_req(&[("Authorization", &basic("alice", "s3cret"))])).is_ok());
        assert!(verify_route_auth(&auth_cfg, &make_req(&[("Authorization", &basic("alice", "wrong"))])).is_err());
        assert!(verify_route_auth(&auth_cfg, &make_req(&[("Authorization", &basic("bob", "s3cret"))])).is_err());
        assert!(verify_route_auth(&auth_cfg, &make_req(&[])).is_err());
    }
}
