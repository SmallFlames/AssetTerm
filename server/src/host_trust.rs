use crate::{ApiError, AppState, auth, model::Asset, owned_asset, ssh};
use axum::{
    Json,
    extract::State,
    http::{HeaderMap, Method, StatusCode},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

#[derive(Clone)]
pub struct Challenge {
    login: String,
    user: String,
    asset: String,
    host: String,
    port: u16,
    username: String,
    old: Option<String>,
    fingerprint: String,
    expires: Instant,
    ready: bool,
    revision: u64,
}
#[derive(Default)]
pub struct TrustState {
    challenges: HashMap<String, Challenge>,
}
impl TrustState {
    fn insert(&mut self, c: Challenge) -> Result<String, ApiError> {
        self.challenges.retain(|_, c| c.expires > Instant::now());
        if self.challenges.len() >= 256 {
            return Err(ApiError::limited());
        }
        let token = auth::random_token();
        self.challenges.insert(auth::token_hash(&token), c);
        Ok(token)
    }
    pub fn take(
        &mut self,
        token: &str,
        login: &str,
        user: &str,
        asset: &Asset,
    ) -> Result<(String, Option<String>, Instant), ApiError> {
        let c = self
            .challenges
            .remove(&auth::token_hash(token))
            .ok_or_else(|| ApiError::bad("HOST_TRUST_EXPIRED"))?;
        if !c.ready
            || c.expires <= Instant::now()
            || c.login != login
            || c.user != user
            || !matches_asset(&c, asset)
        {
            return Err(ApiError::bad("HOST_TRUST_EXPIRED"));
        }
        Ok((c.fingerprint, c.old, c.expires))
    }
}
fn matches_asset(c: &Challenge, a: &Asset) -> bool {
    c.asset == a.id
        && c.host == a.host
        && c.port == a.port
        && c.username == a.username
        && c.revision == a.revision
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeRequest {
    asset_id: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfirmRequest {
    token: String,
}
#[derive(Deserialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct ReauthenticateRequest {
    token: String,
    verified_fingerprint: String,
    password: String,
}
pub async fn cancel(
    State(s): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<ConfirmRequest>,
) -> Result<Json<Value>, ApiError> {
    let (login, user) = auth::authenticate(&s, &headers, &Method::POST).await?;
    let mut state = s.host_trust.lock().await;
    let key = auth::token_hash(&body.token);
    if state
        .challenges
        .get(&key)
        .is_some_and(|c| c.login == login && c.user == user.user_id)
    {
        state.challenges.remove(&key);
    }
    Ok(Json(json!({"ok":true})))
}
fn probe_error(code: &'static str) -> ApiError {
    ApiError {
        status: StatusCode::BAD_GATEWAY,
        code,
    }
}

pub async fn probe(
    State(s): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<ProbeRequest>,
) -> Result<Json<Value>, ApiError> {
    let (login, user) = auth::authenticate(&s, &headers, &Method::POST).await?;
    let asset = owned_asset(&s, &user.user_id, &body.asset_id).await?;
    crate::business_log::result(json!({"target_asset":crate::business_log::asset(&asset)}));
    {
        let mut rates = s.connect_rate.lock().await;
        rates.retain(|_, r| r.started.elapsed() < Duration::from_secs(60));
        if !rates
            .entry(user.user_id.clone())
            .or_insert(auth::RateLimit {
                started: Instant::now(),
                count: 0,
            })
            .take(10)
        {
            return Err(ApiError::limited());
        }
    }
    let fingerprint = ssh::observe_fingerprint(&asset.host, asset.port)
        .await
        .map_err(probe_error)?;
    // Serializes trust operations and session handshakes in this process.
    let mut state = s.host_trust.lock().await;
    let current_asset = owned_asset(&s, &user.user_id, &body.asset_id).await?;
    if current_asset.host != asset.host
        || current_asset.port != asset.port
        || current_asset.revision != asset.revision
    {
        return Err(ApiError::bad("HOST_TRUST_CHANGED"));
    }
    let old: Option<String> =
        sqlx::query_scalar("SELECT CAST(fingerprint AS CHAR CHARACTER SET utf8mb4) FROM at_asset_host_keys WHERE asset_id=?")
            .bind(&asset.id)
            .fetch_optional(&s.pool)
            .await?;
    let first = old.is_none();
    let changed = old.as_ref().is_some_and(|pin| pin != &fingerprint);
    crate::business_log::result(json!({"target_asset":crate::business_log::asset(&asset),"trust_state":if first {"First connection"} else if changed {"Host identity changed"} else {"Host identity matched"},"fingerprint":"[REDACTED]"}));
    let challenge = Challenge {
        login,
        user: user.user_id,
        asset: asset.id,
        host: asset.host,
        port: asset.port,
        username: asset.username,
        old: old.clone(),
        fingerprint: fingerprint.clone(),
        expires: Instant::now() + Duration::from_secs(120),
        ready: !changed,
        revision: asset.revision,
    };
    let token = state.insert(challenge)?;
    Ok(Json(
        json!({"state":if changed {"changed"} else if first {"first"} else {"known"},"host":current_asset.host,"port":current_asset.port,"fingerprint":fingerprint,"old_fingerprint":if changed {old} else {None},"token":token,"expires_in":120}),
    ))
}

pub async fn confirm(
    State(s): State<AppState>,
    headers: HeaderMap,
    Json(mut body): Json<ReauthenticateRequest>,
) -> Result<Json<Value>, ApiError> {
    let (login, user) = auth::authenticate(&s, &headers, &Method::POST).await?;
    let mut state = s.host_trust.lock().await;
    let key = auth::token_hash(&body.token);
    let c = state
        .challenges
        .remove(&key)
        .ok_or_else(|| ApiError::bad("HOST_TRUST_EXPIRED"))?;
    if c.ready || c.expires <= Instant::now() || c.login != login || c.user != user.user_id {
        return Err(ApiError::bad("HOST_TRUST_EXPIRED"));
    }
    let asset = owned_asset(&s, &user.user_id, &c.asset).await?;
    if !matches_asset(&c, &asset) {
        return Err(ApiError::bad("HOST_TRUST_CHANGED"));
    }
    // Password proves the operator's identity, never the remote host's identity.
    // The supplied SHA256 value must come from an independent trusted channel.
    if body.verified_fingerprint != c.fingerprint {
        let mut tx = s.pool.begin().await?;
        crate::credentials::audit(
            &mut tx,
            &user.user_id,
            &asset.id,
            "host_verification_failed",
        )
        .await?;
        tx.commit().await?;
        crate::business_log::committed("at_security_audit","Insert host verification failure audit",Some(1),json!({"asset_id":asset.id,"event":"host_verification_failed"}));
        return Err(ApiError::forbidden("HOST_VERIFICATION_FAILED"));
    }
    let password = zeroize::Zeroizing::new(std::mem::take(&mut body.password));
    if password.is_empty() || password.len() > 1024 {
        return Err(ApiError::forbidden("REAUTH_FAILED"));
    }
    let permit = s
        .password_workers
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError::limited())?;
    let password_hash: String =
        sqlx::query_scalar("SELECT password_hash FROM at_users WHERE id=? AND enabled=TRUE")
            .bind(&user.user_id)
            .fetch_optional(&s.pool)
            .await?
            .ok_or_else(ApiError::unauthorized)?;
    let valid = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        auth::verify_password(&password, &password_hash)
    })
    .await
    .map_err(|_| ApiError::forbidden("REAUTH_FAILED"))?;
    if !valid {
        let mut tx = s.pool.begin().await?;
        crate::credentials::audit(&mut tx, &user.user_id, &asset.id, "host_reauth_failed").await?;
        tx.commit().await?;
        crate::business_log::committed("at_security_audit","Insert account reauthentication failure audit",Some(1),json!({"asset_id":asset.id,"event":"host_reauth_failed"}));
        return Err(ApiError::forbidden("REAUTH_FAILED"));
    }
    let observed = ssh::observe_fingerprint(&c.host, c.port)
        .await
        .map_err(probe_error)?;
    if observed != c.fingerprint || Instant::now() >= c.expires {
        return Err(ApiError::bad("HOST_TRUST_CHANGED"));
    }
    let pin: Option<String> =
        sqlx::query_scalar("SELECT CAST(fingerprint AS CHAR CHARACTER SET utf8mb4) FROM at_asset_host_keys WHERE asset_id=?")
            .bind(&c.asset)
            .fetch_optional(&s.pool)
            .await?;
    if pin != c.old {
        return Err(ApiError::bad("HOST_TRUST_CHANGED"));
    }
    let mut tx = s.pool.begin().await?;
    crate::credentials::audit(&mut tx, &user.user_id, &asset.id, "host_reauth_confirmed").await?;
    tx.commit().await?;
    crate::business_log::committed("at_security_audit","Insert host confirmation audit",Some(1),json!({"asset_id":asset.id,"event":"host_reauth_confirmed"}));
    let token = state.insert(Challenge { ready: true, ..c })?;
    Ok(Json(json!({"token":token})))
}
