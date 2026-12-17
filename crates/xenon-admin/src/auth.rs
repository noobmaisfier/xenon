use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use axum::{
    extract::{Request, State},
    http::{header, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use xenon_config::AdminConfig;

use crate::AdminState;

pub const SESSION_COOKIE: &str = "xenon_session";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    pub sub: String,
    pub role: String,
    pub scopes: Vec<String>,
    pub exp: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuthPrincipal {
    pub subject: String,
    pub kind: String,
    pub scopes: Vec<String>,
}

impl AuthPrincipal {
    pub fn has_scope(&self, required: &str) -> bool {
        self.scopes.iter().any(|s| s == "*" || s == required)
    }
}

pub fn hash_password(password: &str) -> Result<String, String> {
    let salt = SaltString::generate(&mut argon2::password_hash::rand_core::OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| e.to_string())
}

pub fn verify_password(password: &str, hash: &str) -> bool {
    if hash.is_empty() {
        return false;
    }
    let Ok(parsed) = PasswordHash::new(hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

pub fn sha256_hex(raw: &str) -> String {
    hex::encode(Sha256::digest(raw.as_bytes()))
}

pub fn issue_jwt(cfg: &AdminConfig, username: &str) -> Result<String, String> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as usize)
        .unwrap_or(0);
    let claims = Claims {
        sub: username.to_string(),
        role: "admin".to_string(),
        scopes: vec!["*".to_string()],
        exp: now + (cfg.session_ttl_secs as usize),
    };
    encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(cfg.jwt_secret.as_bytes()),
    )
    .map_err(|e| e.to_string())
}

pub fn verify_jwt(cfg: &AdminConfig, token: &str) -> Option<AuthPrincipal> {
    let data = decode::<Claims>(
        token,
        &DecodingKey::from_secret(cfg.jwt_secret.as_bytes()),
        &Validation::default(),
    )
    .ok()?;
    Some(AuthPrincipal {
        subject: data.claims.sub,
        kind: "jwt_session".to_string(),
        scopes: data.claims.scopes,
    })
}

pub fn authenticate_request(cfg: &AdminConfig, req: &Request) -> Option<AuthPrincipal> {
    // 1) Check Authorization: Bearer <token_or_key>
    if let Some(auth_hdr) = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        if let Some(token) = auth_hdr.strip_prefix("Bearer ").map(str::trim) {
            if let Some(p) = match_api_key(cfg, token) {
                return Some(p);
            }
            if let Some(p) = verify_jwt(cfg, token) {
                return Some(p);
            }
        }
    }

    // 2) Check X-API-Key header
    if let Some(api_key) = req
        .headers()
        .get("x-api-key")
        .and_then(|v| v.to_str().ok())
    {
        if let Some(p) = match_api_key(cfg, api_key.trim()) {
            return Some(p);
        }
    }

    // 3) Check HttpOnly session cookie
    if let Some(cookie_hdr) = req
        .headers()
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
    {
        for part in cookie_hdr.split(';') {
            let trimmed = part.trim();
            if let Some(tok) = trimmed.strip_prefix(&format!("{SESSION_COOKIE}=")) {
                if let Some(p) = verify_jwt(cfg, tok) {
                    return Some(p);
                }
            }
        }
    }

    None
}

fn match_api_key(cfg: &AdminConfig, raw_key: &str) -> Option<AuthPrincipal> {
    let incoming_hash = sha256_hex(raw_key);
    for key in &cfg.api_keys {
        if key.key_hash.is_empty() {
            continue;
        }
        if incoming_hash.len() == key.key_hash.len()
            && bool::from(
                incoming_hash
                    .as_bytes()
                    .ct_eq(key.key_hash.to_ascii_lowercase().as_bytes()),
            )
        {
            return Some(AuthPrincipal {
                subject: key.name.clone(),
                kind: "api_key".to_string(),
                scopes: key.scopes.clone(),
            });
        }
    }
    None
}

pub async fn require_auth(
    State(state): State<AdminState>,
    mut req: Request,
    next: Next,
) -> Response {
    let cfg = state.config_mgr.get();
    if !cfg.admin.enabled {
        req.extensions_mut().insert(AuthPrincipal {
            subject: "anonymous".to_string(),
            kind: "disabled".to_string(),
            scopes: vec!["*".to_string()],
        });
        return next.run(req).await;
    }

    match authenticate_request(&cfg.admin, &req) {
        Some(principal) => {
            req.extensions_mut().insert(principal);
            next.run(req).await
        }
        None => (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "Unauthorized" })),
        )
            .into_response(),
    }
}
