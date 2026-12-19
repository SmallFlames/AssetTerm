pub mod account;
pub mod auth;
pub mod business_log;
pub mod config;
pub mod credentials;
pub mod db;
pub mod download;
pub mod groups;
pub mod host_trust;
pub mod logging;
pub mod model;
pub mod ssh;
pub mod terminal;
pub mod upload;
pub mod user_data;

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{MySqlPool, Row};
use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::{Mutex, Semaphore};
use tower_http::services::{ServeDir, ServeFile};
use zeroize::Zeroizing;

pub type AppState = Arc<StateData>;
pub struct StateData {
    pub config: config::Config,
    pub pool: MySqlPool,
    pub instance_id: uuid::Uuid,
    pub host_trust: Mutex<host_trust::TrustState>,
    pub logins: Mutex<HashMap<String, auth::LoginSession>>,
    pub terminals: Mutex<HashMap<String, Arc<terminal::LiveSession>>>,
    pub login_rate: Mutex<HashMap<String, auth::RateLimit>>,
    pub login_global: Mutex<auth::RateLimit>,
    pub connect_rate: Mutex<HashMap<String, auth::RateLimit>>,
    pub capacity: Arc<Semaphore>,
    pub password_workers: Arc<Semaphore>,
    pub dummy_hash: String,
    pub credential_keys: Option<credentials::Keyring>,
}
impl StateData {
    pub async fn prune_expired_logins(&self) -> usize {
        let now = Instant::now();
        let mut logins = self.logins.lock().await;
        let before = logins.len();
        logins.retain(|_, login| {
            login.device.clear_expired_setup();
            login.expires > now
        });
        before - logins.len()
    }
    pub fn new(config: config::Config, pool: MySqlPool) -> anyhow::Result<AppState> {
        Self::with_instance(config, pool, uuid::Uuid::new_v4())
    }
    pub fn with_instance(
        config: config::Config,
        pool: MySqlPool,
        instance_id: uuid::Uuid,
    ) -> anyhow::Result<AppState> {
        let max_terminal_sessions = config.max_terminal_sessions;
        Ok(Arc::new(Self {
            config,
            pool,
            instance_id,
            host_trust: Mutex::new(host_trust::TrustState::default()),
            logins: Mutex::new(HashMap::new()),
            terminals: Mutex::new(HashMap::new()),
            login_rate: Mutex::new(HashMap::new()),
            login_global: Mutex::new(auth::RateLimit {
                started: Instant::now(),
                count: 0,
            }),
            connect_rate: Mutex::new(HashMap::new()),
            capacity: Arc::new(Semaphore::new(max_terminal_sessions)),
            password_workers: Arc::new(Semaphore::new(4)),
            dummy_hash: auth::hash_password(&auth::random_token())?,
            credential_keys: credentials::Keyring::from_env()?,
        }))
    }
}
#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: &'static str,
}
impl ApiError {
    pub fn unauthorized() -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            code: "UNAUTHENTICATED",
        }
    }
    pub fn forbidden(code: &'static str) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            code,
        }
    }
    pub fn bad(code: &'static str) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            code,
        }
    }
    pub fn missing() -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            code: "NOT_FOUND",
        }
    }
    pub fn limited() -> Self {
        Self {
            status: StatusCode::TOO_MANY_REQUESTS,
            code: "RATE_LIMITED",
        }
    }
}
impl From<sqlx::Error> for ApiError {
    fn from(error: sqlx::Error) -> Self {
        business_log::sql_error(&error);
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            code: "DATABASE_UNAVAILABLE",
        }
    }
}
impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut response = (
            self.status,
            Json(json!({"error":{"code":self.code,"message":self.code}})),
        )
            .into_response();
        response.extensions_mut().insert(logging::ErrorCode(self.code));
        response
    }
}

pub fn router(state: AppState) -> Router {
    let dir = state.config.web_dir.clone();
    // Only SPA pages serve the application shell. Missing bundles, API and
    // websocket paths must retain their normal HTTP status and content type.
    let index = ServeFile::new(std::path::Path::new(&dir).join("index.html"));
    let mut app = Router::new();
    for path in [
        "/login", "/login/verify", "/connections", "/connections/{tab}",
        "/sessions", "/assets", "/favorites", "/recent",
        "/history", "/history/sessions", "/history/transfers", "/history/commands",
        "/transfers", "/transfers/tasks", "/transfers/station",
        "/settings", "/settings/general", "/settings/appearance", "/settings/terminal",
        "/settings/ssh", "/settings/security", "/settings/shortcuts",
        "/settings/shortcuts/global", "/settings/shortcuts/terminal",
        "/settings/shortcuts/broadcast", "/settings/transfer",
        "/settings/transfer/tasks", "/settings/transfer/station",
    ] {
        for page in [path.to_owned(), format!("{path}/")] {
            app = app.route_service(&page, index.clone());
        }
    }
    app
        .route("/health", get(|| async { Json(json!({"status":"ok"})) }))
        .route("/ready", get(ready))
        .route("/api/auth/login", post(login))
        .route("/api/auth/logout", post(logout))
        .route("/api/auth/me", get(me))
        .route("/api/account/preferences", get(account::preferences).patch(account::save))
        .route("/api/account/workspace", get(user_data::workspace).patch(user_data::save_workspace))
        .route("/api/activity", get(user_data::activity))
        .route("/api/activity/{id}", axum::routing::put(user_data::put_activity).delete(user_data::delete_activity))
        .route("/api/account/security", get(account::security).post(account::change))
        .route("/api/account/sessions/{id}", axum::routing::delete(account::revoke))
        .route("/api/assets", get(list_assets).post(create_asset))
        .route("/api/groups", get(groups::list).post(groups::create))
        .route("/api/groups/import", post(groups::import))
        .route("/api/groups/{id}", axum::routing::delete(groups::delete))
        .route("/api/host-trust/probe", post(host_trust::probe))
        .route("/api/host-trust/confirm", post(host_trust::confirm))
        .route("/api/host-trust/cancel", post(host_trust::cancel))
        .route(
            "/api/assets/{id}",
            get(get_asset).patch(update_asset).delete(delete_asset),
        )
        .route("/api/sessions", get(terminal::list).post(terminal::create))
        .route("/api/sessions/{id}/directory", get(download::list))
        .route(
            "/api/sessions/{id}/download-check",
            post(download::preflight),
        )
        .route(
            "/api/sessions/{id}/download",
            post(download::native_download),
        )
        .route(
            "/api/sessions/{id}",
            get(terminal::detail).delete(terminal::close),
        )
        .route("/ws/sessions/{id}", get(terminal::upgrade))
        .route("/ws/sessions/{id}/upload", get(upload::upgrade))
        .route("/ws/sessions/{id}/download", get(download::upgrade))
        .fallback_service(ServeDir::new(dir).append_index_html_on_directories(true))
        .layer(DefaultBodyLimit::max(96 * 1024))
        .layer(axum::middleware::map_response(
            |mut response: Response| async move {
                // Framework extractor diagnostics can reflect user-supplied text.
                if matches!(
                    response.status(),
                    StatusCode::UNPROCESSABLE_ENTITY | StatusCode::PAYLOAD_TOO_LARGE
                ) {
                    let error_code = response.extensions().get::<logging::ErrorCode>().copied()
                        .unwrap_or(logging::ErrorCode("INVALID_REQUEST"));
                    response = (
                        response.status(),
                        Json(
                            json!({"error":{"code":"INVALID_REQUEST","message":"INVALID_REQUEST"}}),
                        ),
                    )
                        .into_response();
                    response.extensions_mut().insert(error_code);
                }
                response
                    .headers_mut()
                    .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
                response.headers_mut().insert(
                    header::X_CONTENT_TYPE_OPTIONS,
                    HeaderValue::from_static("nosniff"),
                );
                response
                    .headers_mut()
                    .insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
                response
            },
        ))
        .layer(axum::middleware::from_fn_with_state(state.clone(), logging::request))
        .with_state(state)
}
async fn ready(State(s): State<AppState>) -> Result<Json<Value>, ApiError> {
    sqlx::query("SELECT 1").execute(&s.pool).await?;
    Ok(Json(json!({"status":"ready"})))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginRequest {
    #[serde(default)]
    code: String,
    username: String,
    password: String,
}
async fn login(
    State(s): State<AppState>,
    headers: HeaderMap,
    Json(mut body): Json<LoginRequest>,
) -> Result<Response, ApiError> {
    let password = Zeroizing::new(std::mem::take(&mut body.password));
    auth::check_origin(&headers, &s.config.origin)?;
    if body.username.is_empty() || body.username.len() > 64 || password.len() > 1024 {
        return Err(ApiError::bad("INVALID_LOGIN"));
    }
    if !s.login_global.lock().await.take(60) {
        return Err(ApiError::limited());
    }
    {
        let mut rates = s.login_rate.lock().await;
        rates.retain(|_, v| v.started.elapsed() < Duration::from_secs(60));
        if !rates
            .entry(body.username.to_lowercase())
            .or_insert(auth::RateLimit {
                started: Instant::now(),
                count: 0,
            })
            .take(5)
        {
            return Err(ApiError::limited());
        }
    }
    let permit = s
        .password_workers
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError::limited())?;
    let user = sqlx::query(
        "SELECT id,username,password_hash FROM at_users WHERE username=? AND enabled=TRUE",
    )
    .bind(&body.username)
    .fetch_optional(&s.pool)
    .await?;
    let hash = user
        .as_ref()
        .map(|r| r.get::<String, _>("password_hash"))
        .unwrap_or_else(|| s.dummy_hash.clone());
    let valid = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        auth::verify_password(&password, &hash)
    })
    .await
    .map_err(|_| ApiError::unauthorized())?;
    let user = user.filter(|_| valid).ok_or_else(ApiError::unauthorized)?;
    let mut tx = s.pool.begin().await?;
    let verified_totp = account::login_check(&s, &mut tx, user.get("id"), user.get("password_hash"), &body.code).await?;
    let token = auth::random_token();
    let prefs: Option<Value> = sqlx::query_scalar("SELECT preferences FROM at_users WHERE id=?")
        .bind(user.get::<&str,_>("id")).fetch_one(&mut *tx).await?;
    let mut session = auth::LoginSession {
        device: account::Device::new(&headers),
        user_id: user.get("id"),
        username: user.get("username"),
        expires: Instant::now() + Duration::from_secs(s.config.session_secs),
    };
    let response = json!({"user":{"id":session.user_id,"username":session.username},"username":session.username});
    let user_id = session.user_id.clone();
    let mut logins = s.logins.lock().await;
    logins.retain(|_, v| v.expires > Instant::now());
    if logins.len() >= 10000 {
        return Err(ApiError::limited());
    }
    if let Some(other) = logins.values().find(|v|v.user_id==session.user_id) {
        session.device.transfers = other.device.transfers.clone();
    }
    if let Some(prefs) = prefs { session.device.transfers.update(&prefs); }
    let key = auth::token_hash(&token);
    logins.insert(key.clone(), session);
    drop(logins);
    if let Err(error) = tx.commit().await {
        s.logins.lock().await.remove(&key);
        return Err(error.into());
    }
    if verified_totp { business_log::committed("at_users","Update two-factor verification state",Some(1),json!({"code":"[REDACTED]"})); }
    let cookie = format!(
        "assetterm_session={token}; HttpOnly; SameSite=Strict; Path=/{}",
        if s.config.secure_cookie {
            "; Secure"
        } else {
            ""
        }
    );
    let mut response = ([(header::SET_COOKIE, cookie)], Json(response)).into_response();
    response.extensions_mut().insert(logging::RequestUser(user_id));
    Ok(response)
}
async fn logout(State(s): State<AppState>, headers: HeaderMap) -> Result<Response, ApiError> {
    let (hash, _) = auth::authenticate(&s, &headers, &Method::POST).await?;
    s.logins.lock().await.remove(&hash);
    let mut cancelled = 0usize;
    for session in s
        .terminals
        .lock()
        .await
        .values()
        .filter(|v| v.login_hash == hash)
    {
        session.cancel.cancel();
        cancelled += 1;
    }
    business_log::result(json!({"closed_login":true,"cancelled_ssh_sessions":cancelled}));
    Ok((
        [(
            header::SET_COOKIE,
            "assetterm_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0",
        )],
        Json(json!({"ok":true})),
    )
        .into_response())
}
async fn me(State(s): State<AppState>, headers: HeaderMap) -> Result<Json<Value>, ApiError> {
    let (_, u) = auth::authenticate(&s, &headers, &Method::GET).await?;
    Ok(Json(json!({"id":u.user_id,"username":u.username})))
}
#[derive(Deserialize)]
struct Search {
    q: Option<String>,
}
async fn list_assets(
    State(s): State<AppState>,
    headers: HeaderMap,
    Query(search): Query<Search>,
) -> Result<Json<Vec<model::Asset>>, ApiError> {
    let (_, u) = auth::authenticate(&s, &headers, &Method::GET).await?;
    let q = search.q.unwrap_or_default();
    if q.len() > 128 {
        return Err(ApiError::bad("INVALID_SEARCH"));
    }
    let assets: Vec<model::Asset> = sqlx::query_as("SELECT * FROM at_assets WHERE owner_id=? AND (LOCATE(?,name)>0 OR LOCATE(?,host)>0) ORDER BY created_at DESC LIMIT 1000").bind(u.user_id).bind(&q).bind(&q).fetch_all(&s.pool).await?;
    business_log::result(json!({"returned_count":assets.len(),"limit":1000}));
    Ok(Json(assets))
}
pub async fn owned_asset(s: &AppState, user: &str, id: &str) -> Result<model::Asset, ApiError> {
    sqlx::query_as("SELECT * FROM at_assets WHERE id=? AND owner_id=?")
        .bind(id)
        .bind(user)
        .fetch_optional(&s.pool)
        .await?
        .ok_or_else(ApiError::missing)
}
async fn get_asset(
    State(s): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<model::Asset>, ApiError> {
    let (_, u) = auth::authenticate(&s, &headers, &Method::GET).await?;
    Ok(Json(owned_asset(&s, &u.user_id, &id).await?))
}
async fn create_asset(
    State(s): State<AppState>,
    headers: HeaderMap,
    Json(a): Json<model::AssetInput>,
) -> Result<Response, ApiError> {
    let (_, u) = auth::authenticate(&s, &headers, &Method::POST).await?;
    if !a.valid() {
        return Err(ApiError::bad("INVALID_ASSET"));
    }
    let id = uuid::Uuid::new_v4().to_string();
    let mut tx = s.pool.begin().await?;
    groups::validate(&mut tx, &u.user_id, &a.tags).await?;
    sqlx::query("INSERT INTO at_assets (id,owner_id,name,host,port,username,auth_type,tags,has_credentials) VALUES (?,?,?,?,?,?,?,?,?)").bind(&id).bind(&u.user_id).bind(a.name).bind(a.host.to_ascii_lowercase()).bind(a.port).bind(a.username).bind(a.auth_type).bind(sqlx::types::Json(a.tags)).bind(a.credentials.is_some()).execute(&mut *tx).await?;
    let asset: model::Asset = sqlx::query_as("SELECT * FROM at_assets WHERE id=?")
        .bind(&id)
        .fetch_one(&mut *tx)
        .await?;
    if let Some(value) = a.credentials.as_ref() {
        credentials::save(&mut tx, s.credential_keys.as_ref(), &asset, value).await?;
    }
    credentials::audit(&mut tx, &u.user_id, &id, "asset_created").await?;
    tx.commit().await?;
    business_log::committed("at_assets","Insert",Some(1),business_log::asset(&asset));
    if asset.has_credentials {
        business_log::committed("at_asset_credentials","Insert encrypted credentials",Some(1),json!({"asset_id":id,"credential":"[REDACTED]"}));
    }
    business_log::committed("at_security_audit","Insert audit record",Some(1 + u64::from(asset.has_credentials)),json!({"events":if asset.has_credentials {vec!["asset_created","credentials_saved"]} else {vec!["asset_created"]},"asset_id":id}));
    let mut response = (StatusCode::CREATED, Json(asset)).into_response();
    response.extensions_mut().insert(logging::RequestResource("asset", id, None));
    Ok(response)
}
async fn update_asset(
    State(s): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(a): Json<model::AssetInput>,
) -> Result<Json<model::Asset>, ApiError> {
    let (_, u) = auth::authenticate(&s, &headers, &Method::PATCH).await?;
    if !a.valid() {
        return Err(ApiError::bad("INVALID_ASSET"));
    }
    let mut tx = s.pool.begin().await?;
    groups::validate(&mut tx, &u.user_id, &a.tags).await?;
    let old: model::Asset =
        sqlx::query_as("SELECT * FROM at_assets WHERE id=? AND owner_id=? FOR UPDATE")
            .bind(&id)
            .bind(&u.user_id)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(ApiError::missing)?;
    let revision = a
        .revision
        .ok_or_else(|| ApiError::bad("REVISION_REQUIRED"))?;
    if revision != old.revision {
        return Err(ApiError {
            status: StatusCode::CONFLICT,
            code: "REVISION_CONFLICT",
        });
    }
    let target_changed =
        old.host != a.host.to_ascii_lowercase() || old.port != a.port || old.username != a.username;
    let clear = a.clear_credentials || target_changed || old.auth_type != a.auth_type;
    if clear {
        sqlx::query("DELETE FROM at_asset_credentials WHERE asset_id=?")
            .bind(&id)
            .execute(&mut *tx)
            .await?;
        credentials::audit(&mut tx, &u.user_id, &id, "credentials_cleared").await?;
    }
    if old.host != a.host.to_ascii_lowercase() || old.port != a.port {
        sqlx::query("DELETE FROM at_asset_host_keys WHERE asset_id=?")
            .bind(&id)
            .execute(&mut *tx)
            .await?;
        credentials::audit(&mut tx, &u.user_id, &id, "host_target_changed").await?;
    }
    let saved = a.credentials.is_some() || (old.has_credentials && !clear);
    sqlx::query("UPDATE at_assets SET name=?,host=?,port=?,username=?,auth_type=?,tags=?,has_credentials=?,revision=revision+1,updated_at=UTC_TIMESTAMP(6) WHERE id=? AND owner_id=?").bind(a.name).bind(a.host.to_ascii_lowercase()).bind(a.port).bind(a.username).bind(a.auth_type).bind(sqlx::types::Json(a.tags)).bind(saved).bind(&id).bind(&u.user_id).execute(&mut *tx).await?;
    let asset: model::Asset = sqlx::query_as("SELECT * FROM at_assets WHERE id=?")
        .bind(&id)
        .fetch_one(&mut *tx)
        .await?;
    if let Some(value) = a.credentials.as_ref() {
        credentials::save(&mut tx, s.credential_keys.as_ref(), &asset, value).await?;
    }
    credentials::audit(&mut tx, &u.user_id, &id, "asset_updated").await?;
    tx.commit().await?;
    business_log::committed("at_assets","Update",Some(1),json!({"asset_id":id,"changes":business_log::differences(&business_log::asset(&old),&business_log::asset(&asset))}));
    if clear { business_log::committed("at_asset_credentials","Delete existing credentials by asset",None,json!({"asset_id":id,"credential":"[REDACTED]"})); }
    if old.host != asset.host || old.port != asset.port { business_log::committed("at_asset_host_keys","Delete previous host identity by asset",None,json!({"asset_id":id})); }
    if a.credentials.is_some() { business_log::committed("at_asset_credentials","Upsert encrypted credentials",None,json!({"asset_id":id,"credential":"[REDACTED]"})); }
    let audit_count = 1 + u64::from(clear) + u64::from(old.host != asset.host || old.port != asset.port) + u64::from(a.credentials.is_some());
    business_log::committed("at_security_audit","Insert audit record",Some(audit_count),json!({"asset_id":id}));
    Ok(Json(asset))
}
async fn delete_asset(
    State(s): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let (_, u) = auth::authenticate(&s, &headers, &Method::DELETE).await?;
    let mut tx = s.pool.begin().await?;
    let old: model::Asset = sqlx::query_as("SELECT * FROM at_assets WHERE id=? AND owner_id=? FOR UPDATE")
        .bind(&id).bind(&u.user_id).fetch_optional(&mut *tx).await?.ok_or_else(ApiError::missing)?;
    let result = sqlx::query("DELETE FROM at_assets WHERE id=? AND owner_id=?")
        .bind(&id)
        .bind(&u.user_id)
        .execute(&mut *tx)
        .await?;
    if result.rows_affected() == 0 {
        return Err(ApiError::missing());
    }
    credentials::audit(&mut tx, &u.user_id, &id, "asset_deleted").await?;
    tx.commit().await?;
    business_log::committed("at_assets","Delete",Some(1),business_log::asset(&old));
    business_log::committed("at_asset_credentials","Database cascade deletes associated credentials",None,json!({"asset_id":id,"credential":"[REDACTED]"}));
    business_log::committed("at_asset_host_keys","Database cascade deletes associated host identity",None,json!({"asset_id":id}));
    business_log::committed("at_security_audit","Insert audit record",Some(1),json!({"event":"asset_deleted","asset_id":id}));
    for t in s
        .terminals
        .lock()
        .await
        .values()
        .filter(|t| t.user_id == u.user_id && t.asset.id == id)
    {
        t.cancel.cancel();
    }
    Ok(Json(json!({"ok":true})))
}
