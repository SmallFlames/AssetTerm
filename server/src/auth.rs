use crate::{ApiError, AppState};
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier, password_hash::SaltString};
use axum::http::{HeaderMap, Method};
use rand::{RngCore, rngs::OsRng};
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};

#[derive(Clone)]
pub struct LoginSession {
    pub device: crate::account::Device,
    pub user_id: String,
    pub username: String,
    pub expires: Instant,
}
pub fn random_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
pub fn token_hash(value: &str) -> String {
    format!("{:x}", Sha256::digest(value.as_bytes()))
}
pub fn cookie_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get("cookie")?
        .to_str()
        .ok()?
        .split(';')
        .find_map(|v| v.trim().strip_prefix("assetterm_session="))
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
}
pub fn check_origin(headers: &HeaderMap, expected: &str) -> Result<(), ApiError> {
    let mut origins = headers.get_all("origin").iter();
    if origins.next().and_then(|s| s.to_str().ok()) != Some(expected) || origins.next().is_some() {
        return Err(ApiError::forbidden("ORIGIN_REJECTED"));
    }
    Ok(())
}
pub async fn authenticate(
    state: &AppState,
    headers: &HeaderMap,
    method: &Method,
) -> Result<(String, LoginSession), ApiError> {
    if !matches!(*method, Method::GET | Method::HEAD) {
        check_origin(headers, &state.config.origin)?;
    }
    let hash = token_hash(cookie_token(headers).ok_or_else(ApiError::unauthorized)?);
    let mut sessions = state.logins.lock().await;
    let session = sessions
        .get_mut(&hash)
        .filter(|s| s.expires > Instant::now())
        .map(|s| { s.expires = Instant::now() + Duration::from_secs(state.config.session_secs); s.clone() });
    if session.is_none() {
        sessions.remove(&hash);
    }
    session
        .map(|s| (hash, s))
        .ok_or_else(ApiError::unauthorized)
}
pub fn hash_password(password: &str) -> anyhow::Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|_| anyhow::anyhow!("password hashing failed"))
}
pub fn verify_password(password: &str, hash: &str) -> bool {
    PasswordHash::new(hash).is_ok_and(|h| {
        Argon2::default()
            .verify_password(password.as_bytes(), &h)
            .is_ok()
    })
}
pub struct RateLimit {
    pub started: Instant,
    pub count: u32,
}
impl RateLimit {
    pub fn take(&mut self, max: u32) -> bool {
        if self.started.elapsed() > Duration::from_secs(60) {
            self.started = Instant::now();
            self.count = 0;
        }
        self.count += 1;
        self.count <= max
    }
}
