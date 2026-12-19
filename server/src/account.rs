use crate::{
    ApiError, AppState, auth,
    credentials::{Envelope, Keyring},
};
use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, Method, StatusCode},
};
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{MySql, Row, Transaction};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

#[derive(Default)]
pub struct TransferPolicy {
    active: AtomicUsize,
    limit: AtomicUsize,
    confirm: std::sync::atomic::AtomicBool,
}
impl TransferPolicy {
    pub fn update(&self, prefs: &Value) {
        if let Some(n) = prefs["concurrent"].as_u64() {
            self.limit.store(n as usize, Ordering::Relaxed);
        }
        if let Some(b) = prefs["overwrite"].as_bool() {
            self.confirm.store(b, Ordering::Relaxed);
        }
    }
}
pub struct TransferSlot(Arc<TransferPolicy>);
impl TransferSlot {
    pub async fn acquire(state: &AppState, hash: &str) -> Result<Self, ApiError> {
        let policy = state
            .logins
            .lock()
            .await
            .get(hash)
            .filter(|v| v.expires > Instant::now())
            .ok_or_else(ApiError::unauthorized)?
            .device
            .transfers
            .clone();
        let limit = policy.limit.load(Ordering::Relaxed);
        let slot = Self(policy);
        let previous = slot.0.active.fetch_add(1, Ordering::Relaxed);
        if limit != 0 && previous >= limit {
            return Err(ApiError::limited()); // Drop releases the reservation.
        }
        Ok(slot)
    }
    pub fn confirm(&self) -> bool {
        self.0.confirm.load(Ordering::Relaxed)
    }
}
impl Drop for TransferSlot {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::Relaxed);
    }
}

#[derive(Clone, Default)]
pub struct Device {
    pub transfers: Arc<TransferPolicy>,
    id: String,
    browser: String,
    created: String,
    pending: Option<(Instant, Zeroizing<[u8; 20]>)>,
}
impl Device {
    pub(crate) fn clear_expired_setup(&mut self) {
        if self
            .pending
            .as_ref()
            .is_some_and(|(start, _)| start.elapsed() >= Duration::from_secs(300))
        {
            self.pending = None;
        }
    }
    pub fn new(headers: &HeaderMap) -> Self {
        let agent = headers
            .get("user-agent")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let browser = [
            ("Edg/", "Edge"),
            ("Firefox/", "Firefox"),
            ("Chrome/", "Chrome"),
            ("Safari/", "Safari"),
        ]
        .into_iter()
        .find(|(pattern, _)| agent.contains(pattern))
        .map_or("Browser", |(_, name)| name);
        Self {
            transfers: Default::default(),
            id: uuid::Uuid::new_v4().to_string(),
            browser: browser.into(),
            created: chrono::Utc::now().to_rfc3339(),
            pending: None,
        }
    }
}
fn valid(k: &str, v: &Value) -> bool {
    let n = v.as_u64().unwrap_or(u64::MAX);
    let s = v.as_str().unwrap_or("");
    match k {
        "fontSize" => (12..=22).contains(&n),
        "timeout" => matches!(n, 10 | 15 | 30 | 60),
        "heartbeat" => matches!(n, 10 | 15 | 20 | 30),
        "attempts" => matches!(n, 1 | 2 | 3 | 5),
        "concurrent" => matches!(n, 0..=4 | 6 | 8),
        "retries" => n <= 3,
        "scrollback" => matches!(n, 1000 | 3000 | 5000 | 10000),
        "language" => matches!(s, "en" | "zh-CN"),
        "startup" => matches!(
            s,
            "all" | "favorites" | "manage" | "transfer" | "history" | "settings"
        ),
        "zone" => {
            !s.is_empty()
                && s.len() <= 80
                && s.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"/_+-".contains(&c))
        }
        "sidebar" => matches!(s, "expanded" | "collapsed"),
        "theme" => matches!(s, "navy" | "slate" | "black"),
        "accent" => matches!(s, "blue" | "teal" | "violet" | "rose"),
        "family" => matches!(
            s,
            "Cascadia Code" | "Consolas" | "Menlo" | "Courier New" | "monospace"
        ),
        "cursor" => matches!(s, "block" | "bar" | "underline"),
        "delay" => matches!(s, "fixed" | "backoff"),
        "stationSort" => matches!(s, "Latest First" | "Name" | "Size"),
        "compact" | "blink" | "info" | "tips" | "confirmTransfer" | "shortcuts" | "copy"
        | "paste" | "multiline" | "reconnect" | "overwrite" | "notifications" | "stationUpload"
        | "stationDownload" | "stationGrid" => v.is_boolean(),
        _ => false,
    }
}
pub async fn preferences(State(s): State<AppState>, h: HeaderMap) -> Result<Json<Value>, ApiError> {
    let (_, u) = auth::authenticate(&s, &h, &Method::GET).await?;
    let prefs: Option<Value> =
        sqlx::query_scalar("SELECT preferences FROM at_users WHERE id=? AND enabled=TRUE")
            .bind(&u.user_id)
            .fetch_one(&s.pool)
            .await?;
    Ok(Json(json!({"username":u.username,"preferences":prefs})))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Patch {
    username: String,
    changes: Value,
}
pub async fn save(
    State(s): State<AppState>,
    h: HeaderMap,
    Json(body): Json<Patch>,
) -> Result<Json<Value>, ApiError> {
    let (_, u) = auth::authenticate(&s, &h, &Method::PATCH).await?;
    if u.username != body.username {
        return Err(ApiError::forbidden("ACCOUNT_CHANGED"));
    }
    if !body
        .changes
        .as_object()
        .is_some_and(|m| !m.is_empty() && m.iter().all(|(k, v)| valid(k, v)))
    {
        return Err(ApiError::bad("INVALID_PREFERENCES"));
    }
    let result = sqlx::query("UPDATE at_users SET preferences=JSON_MERGE_PATCH(COALESCE(preferences,JSON_OBJECT()),CAST(? AS JSON)) WHERE id=? AND enabled=TRUE")
       .bind(sqlx::types::Json(&body.changes)).bind(u.user_id).execute(&s.pool).await?;
    crate::business_log::committed("at_users","Update account preferences",Some(result.rows_affected()),json!({"updated_fields":body.changes}));
    u.device.transfers.update(&body.changes);
    Ok(Json(json!({"ok":true})))
}
pub async fn security(State(s): State<AppState>, h: HeaderMap) -> Result<Json<Value>, ApiError> {
    let (current, u) = auth::authenticate(&s, &h, &Method::GET).await?;
    let enabled: i64 = sqlx::query_scalar(
        "SELECT CAST(totp_secret IS NOT NULL AS SIGNED) FROM at_users WHERE id=? AND enabled=TRUE",
    )
    .bind(&u.user_id)
    .fetch_one(&s.pool)
    .await?;
    let sessions:Vec<_>=s.logins.lock().await.iter().filter(|(_,v)|v.user_id==u.user_id && v.expires>Instant::now())
        .map(|(k,v)|json!({"id":v.device.id,"browser":v.device.browser,"created":v.device.created,"current":*k==current})).collect();
    Ok(Json(
        json!({"username":u.username,"twoFactor":enabled!=0,"configured":s.credential_keys.is_some(),"sessions":sessions}),
    ))
}
async fn remove_other(s: &AppState, user: &str, current: &str, id: Option<&str>) -> usize {
    let mut removed = std::collections::HashSet::new();
    s.logins.lock().await.retain(|hash, v| {
        if hash != current && v.user_id == user && id.is_none_or(|target| v.device.id == target) {
            removed.insert(hash.clone());
            false
        } else {
            true
        }
    });
    for session in s.terminals.lock().await.values() {
        if removed.contains(&session.login_hash) {
            session.cancel.cancel();
        }
    }
    removed.len()
}
pub async fn revoke(
    State(s): State<AppState>,
    h: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let (current, u) = auth::authenticate(&s, &h, &Method::DELETE).await?;
    if remove_other(&s, &u.user_id, &current, Some(&id)).await == 0 {
        return Err(ApiError::missing());
    }
    Ok(Json(json!({"ok":true})))
}

fn keys(s: &AppState) -> Result<&Keyring, ApiError> {
    s.credential_keys.as_ref().ok_or(ApiError {
        status: StatusCode::SERVICE_UNAVAILABLE,
        code: "CREDENTIAL_KEY_UNAVAILABLE",
    })
}
// RFC 6238, SHA-1, 6 digits, 30 seconds. Never accept the same step twice.
fn otp(secret: &[u8], step: i64) -> String {
    let mut mac = Hmac::<sha1::Sha1>::new_from_slice(secret).expect("HMAC key");
    mac.update(&step.to_be_bytes());
    let bytes = mac.finalize().into_bytes();
    let pos = (bytes[19] & 15) as usize;
    let num = u32::from_be_bytes(bytes[pos..pos + 4].try_into().unwrap()) & 0x7fff_ffff;
    format!("{:06}", num % 1_000_000)
}
fn verify(secret: &[u8], code: &str, last: Option<i64>, now: i64) -> Result<i64, ApiError> {
    if code.is_empty() {
        return Err(ApiError::bad("TOTP_REQUIRED"));
    }
    let mut accepted = None;
    for step in now - 1..=now + 1 {
        if bool::from(otp(secret, step).as_bytes().ct_eq(code.as_bytes()))
            && last.is_none_or(|prev| step > prev)
        {
            accepted = Some(step);
        }
    }
    accepted.ok_or_else(|| ApiError::bad("INVALID_TOTP"))
}
async fn locked(
    tx: &mut Transaction<'_, MySql>,
    id: &str,
    hash: &str,
) -> Result<(Option<Envelope>, Option<i64>), ApiError> {
    let row=sqlx::query("SELECT password_hash,totp_secret,totp_last_step FROM at_users WHERE id=? AND enabled=TRUE FOR UPDATE").bind(id).fetch_optional(&mut **tx).await?.ok_or_else(ApiError::unauthorized)?;
    if row.get::<String, _>("password_hash") != hash {
        return Err(ApiError::unauthorized());
    }
    let secret: Option<sqlx::types::Json<Envelope>> = row.try_get("totp_secret")?;
    Ok((secret.map(|v| v.0), row.try_get("totp_last_step")?))
}
async fn check_code(
    s: &AppState,
    tx: &mut Transaction<'_, MySql>,
    id: &str,
    secret: &Envelope,
    last: Option<i64>,
    code: &str,
) -> Result<(), ApiError> {
    let plain = keys(s)?.open_totp(id, secret)?;
    let step = verify(&plain, code, last, chrono::Utc::now().timestamp() / 30)?;
    sqlx::query("UPDATE at_users SET totp_last_step=? WHERE id=?")
        .bind(step)
        .bind(id)
        .execute(&mut **tx)
        .await?;
    Ok(())
}
pub async fn login_check(
    s: &AppState,
    tx: &mut Transaction<'_, MySql>,
    id: &str,
    hash: &str,
    code: &str,
) -> Result<bool, ApiError> {
    let (secret, last) = locked(tx, id, hash).await?;
    if let Some(ref secret) = secret {
        check_code(s, tx, id, secret, last, code).await?;
    }
    Ok(secret.is_some())
}

#[derive(Deserialize, zeroize::ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct Change {
    action: String,
    password: String,
    #[serde(default)]
    new_password: String,
    #[serde(default)]
    code: String,
}
pub async fn change(
    State(s): State<AppState>,
    h: HeaderMap,
    Json(mut body): Json<Change>,
) -> Result<Json<Value>, ApiError> {
    let (current, u) = auth::authenticate(&s, &h, &Method::POST).await?;
    crate::business_log::override_operation(match body.action.as_str() {
        "password" => "Change account password", "setup" => "Begin two-factor setup",
        "enable" => "Enable two-factor authentication", "disable" => "Disable two-factor authentication",
        _ => "Update account security settings",
    });
    let id = &u.user_id;
    if !matches!(
        body.action.as_str(),
        "password" | "setup" | "enable" | "disable"
    ) || body.password.len() > 1024
        || body.code.len() > 6
    {
        return Err(ApiError::bad("INVALID_REQUEST"));
    }
    if body.action == "password"
        && (!(12..=256).contains(&body.new_password.chars().count())
            || body.new_password == body.password)
    {
        return Err(ApiError::bad("INVALID_PASSWORD"));
    }
    {
        let mut rates = s.login_rate.lock().await;
        rates.retain(|_, v| v.started.elapsed() < Duration::from_secs(60));
        if !rates
            .entry(format!("security:{id}"))
            .or_insert(auth::RateLimit {
                started: Instant::now(),
                count: 0,
            })
            .take(8)
        {
            return Err(ApiError::limited());
        }
    }
    let permit = s
        .password_workers
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError::limited())?;
    let hash: String =
        sqlx::query_scalar("SELECT password_hash FROM at_users WHERE id=? AND enabled=TRUE")
            .bind(id)
            .fetch_one(&s.pool)
            .await?;
    let password = Zeroizing::new(std::mem::take(&mut body.password));
    let new_password = Zeroizing::new(std::mem::take(&mut body.new_password));
    let changing = body.action == "password";
    let (hash, replacement) = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        if !auth::verify_password(&password, &hash) {
            return Err(ApiError::forbidden("INVALID_CURRENT_PASSWORD"));
        }
        let new_hash = if changing {
            Some(auth::hash_password(&new_password).map_err(|_| ApiError::bad("PASSWORD_FAILED"))?)
        } else {
            None
        };
        Ok((hash, new_hash))
    })
    .await
    .map_err(|_| ApiError::limited())??;
    let mut tx = s.pool.begin().await?;
    let (secret, last) = locked(&mut tx, id, &hash).await?;
    let pending = {
        let mut logins = s.logins.lock().await;
        let session = logins
            .get_mut(&current)
            .filter(|v| v.expires > Instant::now())
            .ok_or_else(ApiError::unauthorized)?;
        if body.action == "setup" && secret.is_none() {
            keys(&s)?;
            let mut seed = Zeroizing::new([0u8; 20]);
            rand::rngs::OsRng.fill_bytes(&mut *seed);
            let text = data_encoding::BASE32_NOPAD.encode(seed.as_ref());
            session.device.pending = Some((Instant::now(), seed));
            return Ok(Json(json!({"secret":text})));
        }
        session.device.pending.clone()
    };
    match body.action.as_str() {
        "enable" if secret.is_none() => {
            let (_, seed) = pending
                .filter(|(started, _)| started.elapsed() < Duration::from_secs(300))
                .ok_or_else(|| ApiError::bad("SETUP_EXPIRED"))?;
            let step = verify(
                seed.as_ref(),
                &body.code,
                None,
                chrono::Utc::now().timestamp() / 30,
            )?;
            let value = keys(&s)?.seal_totp(id, seed.as_ref())?;
            sqlx::query("UPDATE at_users SET totp_secret=?,totp_last_step=? WHERE id=?")
                .bind(sqlx::types::Json(value))
                .bind(step)
                .bind(id)
                .execute(&mut *tx)
                .await?;
        }
        "disable" if secret.is_some() => {
            check_code(&s, &mut tx, id, secret.as_ref().unwrap(), last, &body.code).await?;
            sqlx::query("UPDATE at_users SET totp_secret=NULL,totp_last_step=NULL WHERE id=?")
                .bind(id)
                .execute(&mut *tx)
                .await?;
        }
        "password" => {
            if let Some(secret) = secret {
                check_code(&s, &mut tx, id, &secret, last, &body.code).await?;
            }
            sqlx::query("UPDATE at_users SET password_hash=? WHERE id=?")
                .bind(replacement)
                .bind(id)
                .execute(&mut *tx)
                .await?;
        }
        _ => return Err(ApiError::bad("SECURITY_CHANGED")),
    }
    tx.commit().await?;
    crate::business_log::committed("at_users","Update account security settings",Some(1),json!({"action":body.action,"password":"[REDACTED]","totp_secret":"[REDACTED]","code":"[REDACTED]"}));
    if let Some(v) = s.logins.lock().await.get_mut(&current) {
        v.device.pending = None;
    }
    remove_other(&s, id, &current, None).await;
    crate::logging::event(
        "INFO",
        "account_security_changed",
        &format!("Account {id}: {}", body.action),
        None,
        None,
    );
    Ok(Json(json!({"ok":true})))
}
