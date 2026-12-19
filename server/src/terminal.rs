use crate::{
    ApiError, AppState, auth,
    model::{self, Asset, ClientMessage, ConnectRequest},
    owned_asset, ssh,
};
use axum::{
    Extension, Json,
    extract::{
        Path, State, WebSocketUpgrade,
        ws::{CloseFrame, Message, WebSocket},
    },
    http::{HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
};
use russh::ChannelMsg;
use serde_json::{Value, json};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::{Mutex, OwnedSemaphorePermit};
use tokio_util::sync::CancellationToken;

type UploadReply = tokio::sync::oneshot::Sender<Option<russh::Channel<russh::client::Msg>>>;
type UploadOpening<'a> = std::pin::Pin<
    Box<dyn std::future::Future<Output = Option<russh::Channel<russh::client::Msg>>> + Send + 'a>,
>;

pub struct LiveSession {
    pub id: String,
    pub user_id: String,
    pub login_hash: String,
    pub asset: Asset,
    pub started_at: String,
    pub cancel: CancellationToken,
    pub attached: AtomicBool,
    pub connection: Mutex<Option<ssh::Connection>>,
    pub upload_channels: Mutex<Option<tokio::sync::mpsc::Sender<UploadReply>>>,
    pub upload_limit: Arc<tokio::sync::Semaphore>,
    pub browse_limit: Arc<tokio::sync::Semaphore>,
    pub download_limit: Arc<tokio::sync::Semaphore>,
    pub upload_activity: Arc<AtomicU64>,
    _permit: OwnedSemaphorePermit,
}
impl LiveSession {
    fn metadata(&self) -> Value {
        json!({"id":self.id,"asset":self.asset,"state":if self.cancel.is_cancelled(){"closed"}else if self.attached.load(Ordering::Relaxed){"connected"}else{"connecting"},"started_at":self.started_at,"scenario":"success"})
    }
}
pub async fn create(
    State(s): State<AppState>,
    headers: HeaderMap,
    Json(mut request): Json<ConnectRequest>,
) -> Result<Response, ApiError> {
    let (hash, user) = auth::authenticate(&s, &headers, &Method::POST).await?;
    if !request.valid() {
        return Err(ApiError::bad("INVALID_CONNECTION"));
    }
    {
        let mut rates = s.connect_rate.lock().await;
        rates.retain(|_, r| r.started.elapsed() < Duration::from_secs(60));
        if !rates
            .entry(user.user_id.clone())
            .or_insert(auth::RateLimit {
                started: Instant::now(),
                count: 0,
            })
            .take(120)
        {
            return Err(ApiError::limited());
        }
    }
    let asset = owned_asset(&s, &user.user_id, &request.asset_id).await?;
    crate::business_log::result(json!({"target_asset":crate::business_log::asset(&asset)}));
    let prefs: Option<Value> = sqlx::query_scalar("SELECT preferences FROM at_users WHERE id=? AND enabled=TRUE")
        .bind(&user.user_id).fetch_one(&s.pool).await?;
    let prefs = prefs.unwrap_or(Value::Null);
    let timeout = prefs["timeout"].as_u64().unwrap_or(10).clamp(10,60);
    let keepalive = prefs["heartbeat"].as_u64().unwrap_or(20).clamp(10,30);
    let deadline = tokio::time::Instant::now()+Duration::from_secs(timeout);
    let mut trust = tokio::time::timeout_at(deadline,s.host_trust.lock()).await.map_err(|_|ApiError{status:StatusCode::BAD_GATEWAY,code:"CONNECT_TIMEOUT"})?;
    let fingerprint: Option<String> =
        sqlx::query_scalar("SELECT CAST(fingerprint AS CHAR CHARACTER SET utf8mb4) FROM at_asset_host_keys WHERE asset_id=?")
            .bind(&asset.id)
            .fetch_optional(&s.pool)
            .await?;
    let (approved, old, expires) = if request.trust_token.is_empty() {
        let approved = match &fingerprint {
            Some(pin) => pin.clone(),
            None => ssh::observe_with_timeout(&asset.host, asset.port,deadline.saturating_duration_since(tokio::time::Instant::now()))
                .await
                .map_err(|code| ApiError {
                    status: StatusCode::BAD_GATEWAY,
                    code,
                })?,
        };
        (
            approved,
            fingerprint,
            Instant::now() + Duration::from_secs(120),
        )
    } else {
        let approved = trust.take(&request.trust_token, &hash, &user.user_id, &asset)?;
        if fingerprint != approved.1 {
            return Err(ApiError::bad("HOST_TRUST_CHANGED"));
        }
        approved
    };
    let permit = s
        .capacity
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError::limited())?;
    let id = uuid::Uuid::new_v4().to_string();
    let session = Arc::new(LiveSession {
        id: id.clone(),
        user_id: user.user_id.clone(),
        login_hash: hash.clone(),
        asset: asset.clone(),
        started_at: chrono::Utc::now().to_rfc3339(),
        cancel: CancellationToken::new(),
        attached: AtomicBool::new(false),
        connection: Mutex::new(None),
        upload_channels: Mutex::new(None),
        upload_limit: Arc::new(tokio::sync::Semaphore::new(1)),
        browse_limit: Arc::new(tokio::sync::Semaphore::new(1)),
        download_limit: Arc::new(tokio::sync::Semaphore::new(1)),
        upload_activity: Arc::new(AtomicU64::new(0)),
        _permit: permit,
    });
    {
        let mut active = s.terminals.lock().await;
        active.insert(id.clone(), session.clone());
    }
    // Detached lifecycle owns cleanup even if the HTTP request is abandoned.
    let cleanup_state = s.clone();
    let cleanup_session = session.clone();
    tokio::spawn(async move {
        supervise(cleanup_state, cleanup_session,timeout+30).await;
    });
    let insert = async {
        let mut tx = s.pool.begin().await?;
        sqlx::query(
            "INSERT INTO at_connections (id,user_id,asset_id,state) VALUES (?,?,?,'connecting')",
        )
        .bind(&id)
        .bind(&user.user_id)
        .bind(&asset.id)
        .execute(&mut *tx)
        .await?;
        sqlx::query("INSERT INTO at_connection_owners (connection_id,instance_id) VALUES (?,?)")
            .bind(&id)
            .bind(s.instance_id.to_string())
            .execute(&mut *tx)
            .await?;
        tx.commit().await
    }
    .await;
    if let Err(error) = insert {
        session.cancel.cancel();
        return Err(error.into());
    }
    crate::business_log::committed("at_connections","Insert SSH session in connecting state",Some(1),json!({"session_id":id,"asset_id":asset.id,"state":"connecting"}));
    crate::business_log::committed("at_connection_owners","Record SSH session ownership",Some(1),json!({"session_id":id,"instance_id":s.instance_id}));
    let result = tokio::time::timeout_at(deadline, async {
        let mut tx = s.pool.begin().await.map_err(|_| "DATABASE_UNAVAILABLE")?;
        let locked: Option<u64> = sqlx::query_scalar("SELECT revision FROM at_assets WHERE id=? AND owner_id=? FOR UPDATE")
            .bind(&asset.id).bind(&user.user_id).fetch_optional(&mut *tx).await.map_err(|_| "DATABASE_UNAVAILABLE")?;
        if locked != Some(asset.revision) { return Err("HOST_TRUST_CHANGED"); }
        let current: Option<String> = sqlx::query_scalar("SELECT CAST(fingerprint AS CHAR CHARACTER SET utf8mb4) FROM at_asset_host_keys WHERE asset_id=? FOR UPDATE")
            .bind(&asset.id).fetch_optional(&mut *tx).await.map_err(|_| "DATABASE_UNAVAILABLE")?;
        if current != old { return Err("HOST_TRUST_CHANGED"); }
        // Check host identity before decrypting or sending saved credentials.
        let handshake = match ssh::handshake_with_keepalive(&asset, approved.clone(),keepalive).await {
            Ok(handshake) => handshake,
            Err(code) => {
                crate::credentials::audit(&mut tx, &user.user_id, &asset.id, if code == "HOST_KEY_MISMATCH" {"host_key_mismatch"} else {"ssh_handshake_failed"}).await.map_err(|_| "DATABASE_UNAVAILABLE")?;
                tx.commit().await.map_err(|_| "DATABASE_UNAVAILABLE")?;
                crate::business_log::committed("at_security_audit","Insert SSH handshake failure audit",Some(1),json!({"asset_id":asset.id,"reason":code}));
                return Err(code);
            }
        };
        if Instant::now() >= expires || session.cancel.is_cancelled() || !s.logins.lock().await.get(&hash).is_some_and(|login| login.expires > Instant::now()) { return Err("HOST_TRUST_EXPIRED"); }
        if old.as_ref() != Some(&approved) {
            sqlx::query("INSERT INTO at_asset_host_keys(asset_id,fingerprint,confirmed_by) VALUES (?,?,?) ON DUPLICATE KEY UPDATE fingerprint=VALUES(fingerprint),confirmed_by=VALUES(confirmed_by),confirmed_at=UTC_TIMESTAMP(6)")
                .bind(&asset.id).bind(&approved).bind(&user.user_id).execute(&mut *tx).await.map_err(|_| "DATABASE_UNAVAILABLE")?;
            crate::credentials::audit(&mut tx, &user.user_id, &asset.id, if old.is_none() {"host_first_trusted"} else {"host_key_reauthenticated"}).await.map_err(|_| "DATABASE_UNAVAILABLE")?;
        }
        // Persist trust before any authentication, including if HTTP is abandoned later.
        tx.commit().await.map_err(|_| "DATABASE_UNAVAILABLE")?;
        if old.as_ref() != Some(&approved) {
            crate::business_log::committed("at_asset_host_keys","Save SSH host identity",Some(1),json!({"asset_id":asset.id,"fingerprint":"[REDACTED]"}));
            crate::business_log::committed("at_security_audit","Insert host identity audit",Some(1),json!({"asset_id":asset.id}));
        }
        // Re-lock and revalidate after commit: edits/deletion in the gap must fail closed.
        let mut tx = s.pool.begin().await.map_err(|_| "DATABASE_UNAVAILABLE")?;
        let revision: Option<u64> = sqlx::query_scalar("SELECT revision FROM at_assets WHERE id=? AND owner_id=? FOR UPDATE")
            .bind(&asset.id).bind(&user.user_id).fetch_optional(&mut *tx).await.map_err(|_| "DATABASE_UNAVAILABLE")?;
        let pin: Option<String> = sqlx::query_scalar("SELECT CAST(fingerprint AS CHAR CHARACTER SET utf8mb4) FROM at_asset_host_keys WHERE asset_id=? FOR UPDATE")
            .bind(&asset.id).fetch_optional(&mut *tx).await.map_err(|_| "DATABASE_UNAVAILABLE")?;
        if revision != Some(asset.revision) || pin.as_ref() != Some(&approved) { return Err("HOST_TRUST_CHANGED"); }
        // The asset lock serializes edits with credential use and trust updates.
        if request.uses_saved_credentials() {
            match crate::credentials::load(&mut tx, s.credential_keys.as_ref(), &asset).await {
                Ok(mut value) => {
                    request.auth_type = asset.auth_type.clone();
                    request.password = std::mem::take(&mut value.password);
                    request.private_key = std::mem::take(&mut value.private_key);
                    request.passphrase = std::mem::take(&mut value.passphrase);
                }
                Err(error) => {
                    tx.commit().await.map_err(|_| "DATABASE_UNAVAILABLE")?;
                    return Err(error.code);
                }
            }
        }
        if Instant::now() >= expires || session.cancel.is_cancelled() || !s.logins.lock().await.get(&hash).is_some_and(|login| login.expires > Instant::now()) { return Err("HOST_TRUST_EXPIRED"); }
        let result = ssh::authenticate(handshake, &asset, &request).await;
        if Instant::now() >= expires || session.cancel.is_cancelled() || !s.logins.lock().await.get(&hash).is_some_and(|login| login.expires > Instant::now()) {
            return Err("HOST_TRUST_EXPIRED");
        }
        crate::credentials::audit(&mut tx, &user.user_id, &asset.id, if result.is_ok() {"ssh_auth_succeeded"} else {"ssh_auth_failed"}).await.map_err(|_| "DATABASE_UNAVAILABLE")?;
        tx.commit().await.map_err(|_| "DATABASE_UNAVAILABLE")?;
        crate::business_log::committed("at_security_audit","Insert SSH authentication audit",Some(1),json!({"asset_id":asset.id,"authenticated":result.is_ok()}));
        result
    }).await.unwrap_or(Err("CONNECT_TIMEOUT"));
    drop(trust);
    drop(request);
    match result {
        Ok(mut connection) => {
            if session.cancel.is_cancelled() || !s.logins.lock().await.contains_key(&hash) {
                connection.close().await;
                session.cancel.cancel();
                return Err(ApiError::unauthorized());
            }
            *session.connection.lock().await = Some(connection);
            let mut response = (StatusCode::CREATED, Json(json!({"id":id}))).into_response();
            response.extensions_mut().insert(crate::logging::RequestResource("ssh_session", id, None));
            Ok(response)
        }
        Err(code) => {
            // Cancellation and socket disposal must not wait for database recovery.
            session.cancel.cancel();
            if let Ok(Ok(update)) = tokio::time::timeout(Duration::from_secs(2), sqlx::query("UPDATE at_connections SET state='failed',error_code=?,ended_at=UTC_TIMESTAMP(6) WHERE id=?").bind(code).bind(&id).execute(&s.pool)).await {
                crate::business_log::committed("at_connections","Record SSH connection failure",Some(update.rows_affected()),json!({"session_id":id,"state":"failed","error_code":code}));
            }
            Err(ApiError {
                status: match code {
                    "CREDENTIALS_REQUIRED" => StatusCode::BAD_REQUEST,
                    "CREDENTIAL_KEY_UNAVAILABLE"
                    | "CREDENTIAL_DECRYPT_FAILED"
                    | "DATABASE_UNAVAILABLE" => StatusCode::SERVICE_UNAVAILABLE,
                    _ => StatusCode::BAD_GATEWAY,
                },
                code,
            })
        }
    }
}
async fn supervise(s: AppState, session: Arc<LiveSession>, attach_timeout:u64) {
    let created = Instant::now();
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    loop {
        tokio::select! {
            _=session.cancel.cancelled()=>break,
            _=tick.tick()=>{
                let logins=s.logins.lock().await;
                let valid=logins.get(&session.login_hash).is_some_and(|u|u.expires>Instant::now());
                drop(logins);
                if !valid || (!session.attached.load(Ordering::Relaxed) && created.elapsed()>Duration::from_secs(attach_timeout)){session.cancel.cancel();break;}
            }
        }
    }
    if let Some(mut connection) = session.connection.lock().await.take() {
        connection.close().await;
    }
    s.terminals.lock().await.remove(&session.id);
    let update = tokio::time::timeout(Duration::from_secs(2), sqlx::query("UPDATE at_connections SET state='closed',ended_at=UTC_TIMESTAMP(6) WHERE id=? AND ended_at IS NULL").bind(&session.id).execute(&s.pool)).await;
    crate::logging::background_database(&session,"session_database_closed","Set session state to closed",
        match update { Ok(Ok(result)) => Ok(result.rows_affected()), Ok(Err(_)) => Err("DATABASE_UNAVAILABLE"), Err(_) => Err("DATABASE_TIMEOUT") });
}
pub async fn list(
    State(s): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<Value>>, ApiError> {
    let (hash, u) = auth::authenticate(&s, &headers, &Method::GET).await?;
    Ok(Json(
        s.terminals
            .lock()
            .await
            .values()
            .filter(|v| v.user_id == u.user_id && v.login_hash == hash)
            .map(|v| v.metadata())
            .collect(),
    ))
}
pub(crate) async fn owned(
    s: &AppState,
    headers: &HeaderMap,
    id: &str,
    method: &Method,
) -> Result<Arc<LiveSession>, ApiError> {
    let (hash, u) = auth::authenticate(s, headers, method).await?;
    s.terminals
        .lock()
        .await
        .get(id)
        .filter(|v| v.user_id == u.user_id && v.login_hash == hash)
        .cloned()
        .ok_or_else(ApiError::missing)
}
pub async fn detail(
    State(s): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    Ok(Json(
        owned(&s, &headers, &id, &Method::GET).await?.metadata(),
    ))
}
pub async fn close(
    State(s): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let session = owned(&s, &headers, &id, &Method::DELETE).await?;
    crate::business_log::result(json!({"session_id":id,"asset_id":session.asset.id,"note":"Close requested; see background status logs"}));
    session.cancel.cancel();
    Ok(Json(json!({"ok":true})))
}
pub async fn upgrade(
    State(s): State<AppState>,
    Extension(request_id): Extension<crate::logging::RequestId>,
    headers: HeaderMap,
    Path(id): Path<String>,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    auth::check_origin(&headers, &s.config.origin)?;
    let session = owned(&s, &headers, &id, &Method::GET).await?;
    if session
        .attached
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err(ApiError {
            status: StatusCode::CONFLICT,
            code: "SESSION_ALREADY_ATTACHED",
        });
    }
    if session.cancel.is_cancelled() || session.connection.lock().await.is_none() {
        session.cancel.cancel();
        return Err(ApiError::bad("SESSION_NOT_READY"));
    }
    let failed = session.clone();
    let failed_request = request_id.clone();
    Ok(ws
        .max_message_size(64 * 1024)
        .max_frame_size(64 * 1024)
        .on_failed_upgrade(move |_| {
            crate::logging::websocket(&failed_request, "terminal_upgrade_failed", "Terminal WebSocket upgrade failed.", Some("UPGRADE_FAILED"), None, None);
            failed.cancel.cancel();
        })
        .on_upgrade(move |socket| async move {
            crate::logging::websocket(&request_id, "terminal_started", "Terminal channel opened.", None, None, None);
            let started = Instant::now();
            let reason = run_socket(s, session, socket).await;
            crate::logging::websocket(&request_id, "terminal_finished", "Terminal channel closed.", reason, Some(started.elapsed().as_millis()), None);
        }))
}
async fn run_socket(s: AppState, session: Arc<LiveSession>, mut socket: WebSocket) -> Option<&'static str> {
    let Some(mut connection) = session.connection.lock().await.take() else {
        session.cancel.cancel();
        return Some("SESSION_NOT_READY");
    };
    let connected_update = tokio::time::timeout(
        Duration::from_secs(2),
        sqlx::query("UPDATE at_connections SET state='connected' WHERE id=? AND ended_at IS NULL")
            .bind(&session.id)
            .execute(&s.pool),
    )
    .await;
    crate::logging::background_database(&session,"session_database_connected","Set session state to connected",
        match connected_update { Ok(Ok(result)) => Ok(result.rows_affected()), Ok(Err(_)) => Err("DATABASE_UNAVAILABLE"), Err(_) => Err("DATABASE_TIMEOUT") });
    // SFTP browsing, uploads and downloads each open independent channels;
    // keep a small bounded queue for simultaneous channel requests.
    let (upload_tx, upload_rx) = tokio::sync::mpsc::channel(8);
    *session.upload_channels.lock().await = Some(upload_tx);
    let result = tokio::select! {biased;_=session.cancel.cancelled()=>Ok(()),r=bridge(&mut socket,&mut connection, upload_rx, session.upload_activity.clone(), session.upload_limit.clone(), session.download_limit.clone(), &s, &session.login_hash)=>r};
    let reason = result.as_ref().err().copied();
    *session.upload_channels.lock().await = None;
    connection.close().await;
    // close() sends protocol messages; dropping also forcibly closes the TCP socket.
    drop(connection);
    if let Err(code) = result {
        crate::logging::event("WARN", "terminal_disconnected", "Terminal disconnected.", Some(&session.id), Some(code));
        let _ = send(
            &mut socket,
            Message::Text(
                json!({"type":"error","code":code,"message":code})
                    .to_string()
                    .into(),
            ),
        )
        .await;
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            sqlx::query("UPDATE at_connections SET error_code=? WHERE id=?")
                .bind(code)
                .bind(&session.id)
                .execute(&s.pool),
        )
        .await;
    }
    let _ = send(
        &mut socket,
        Message::Text(json!({"type":"status","state":"closed"}).to_string().into()),
    )
    .await;
    let _ = send(
        &mut socket,
        Message::Close(Some(CloseFrame {
            code: 1000,
            reason: "Session ended".into(),
        })),
    )
    .await;
    session.cancel.cancel();
    reason
}
async fn send(socket: &mut WebSocket, message: Message) -> Result<(), &'static str> {
    tokio::time::timeout(Duration::from_secs(5), socket.send(message))
        .await
        .map_err(|_| "BACKPRESSURE_TIMEOUT")?
        .map_err(|_| "DISCONNECTED")
}

#[derive(Clone, Copy)]
struct HostSample {
    total: u64,
    idle: u64,
    memory_total: u64,
    memory_available: u64,
}

fn parse_host_sample(output: &str) -> Option<HostSample> {
    let mut cpu = None;
    let mut memory_total = None;
    let mut memory_available = None;
    for line in output.lines() {
        if let Some(rest) = line.strip_prefix("cpu ") {
            let values: Vec<u64> = rest
                .split_whitespace()
                .map(str::parse)
                .collect::<Result<_, _>>()
                .ok()?;
            if values.len() < 4 {
                return None;
            }
            let total = values
                .iter()
                .take(8)
                .try_fold(0u64, |sum, n| sum.checked_add(*n))?;
            let idle = values[3].checked_add(*values.get(4).unwrap_or(&0))?;
            cpu = Some((total, idle));
        } else if let Some(rest) = line.strip_prefix("MemTotal:") {
            memory_total = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<u64>().ok());
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            memory_available = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<u64>().ok());
        }
    }
    let (total, idle) = cpu?;
    let memory_total = memory_total?;
    let memory_available = memory_available?;
    if memory_total == 0 || memory_available > memory_total || idle > total {
        return None;
    }
    Some(HostSample {
        total,
        idle,
        memory_total,
        memory_available,
    })
}

async fn host_metrics(
    handle: &russh::client::Handle<ssh::PinnedHost>,
    tx: tokio::sync::mpsc::Sender<Value>,
) {
    let mut ticker = tokio::time::interval(Duration::from_secs(5));
    let mut previous: Option<HostSample> = None;
    loop {
        ticker.tick().await;
        let result = tokio::time::timeout(Duration::from_secs(3), async {
            let mut channel = handle.channel_open_session().await.ok()?;
            channel
                .exec(true, "cat /proc/stat /proc/meminfo")
                .await
                .ok()?;
            let mut data = Vec::new();
            let mut exit_success = false;
            while let Some(message) = channel.wait().await {
                match message {
                    ChannelMsg::Data { data: chunk } => {
                        if data.len() + chunk.len() > 65536 {
                            return None;
                        }
                        data.extend_from_slice(&chunk);
                    }
                    ChannelMsg::ExitStatus { exit_status } => exit_success = exit_status == 0,
                    ChannelMsg::Close => break,
                    ChannelMsg::Failure => return None,
                    _ => {}
                }
            }
            if !exit_success {
                return None;
            }
            parse_host_sample(std::str::from_utf8(&data).ok()?)
        })
        .await
        .ok()
        .flatten();
        let message = if let Some(sample) = result {
            let cpu = previous.and_then(|old| {
                let total = sample.total.checked_sub(old.total)?;
                let idle = sample.idle.checked_sub(old.idle)?;
                (total > 0 && idle <= total).then_some((total - idle) as f64 * 100.0 / total as f64)
            });
            previous = Some(sample);
            json!({"type":"metrics","cpu_percent":cpu,"memory_percent":(sample.memory_total-sample.memory_available) as f64 * 100.0 / sample.memory_total as f64})
        } else {
            previous = None;
            json!({"type":"metrics","cpu_percent":null,"memory_percent":null})
        };
        if tx.send(message).await.is_err() {
            break;
        }
    }
}
async fn bridge(
    socket: &mut WebSocket,
    connection: &mut ssh::Connection,
    mut upload_rx: tokio::sync::mpsc::Receiver<UploadReply>,
    upload_activity: Arc<AtomicU64>,
    upload_limit: Arc<tokio::sync::Semaphore>,
    download_limit: Arc<tokio::sync::Semaphore>,
    state: &AppState,
    login_hash: &str,
) -> Result<(), &'static str> {
    send(
        socket,
        Message::Text(
            json!({"type":"status","state":"connected"})
                .to_string()
                .into(),
        ),
    )
    .await?;
    let mut heartbeat = tokio::time::interval(Duration::from_secs(15));
    let mut last_received = Instant::now();
    let _ = upload_activity;
    let (metrics_tx, mut metrics_rx) = tokio::sync::mpsc::channel(1);
    let metrics = host_metrics(&connection.handle, metrics_tx);
    tokio::pin!(metrics);
    let mut upload_reply = None;
    let mut opening: Option<UploadOpening<'_>> = None;
    loop {
        tokio::select! {
            Some(reply) = upload_rx.recv(), if opening.is_none() => {
                upload_reply = Some(reply);
                opening = Some(Box::pin(async { tokio::time::timeout(Duration::from_secs(5), connection.handle.channel_open_session()).await.ok().and_then(Result::ok) }));
            },
            channel = async { opening.as_mut().expect("guarded").await }, if opening.is_some() => {
                opening = None;
                if let Some(reply) = upload_reply.take() { let _ = reply.send(channel); }
            },
            _ = &mut metrics => {},
            Some(value) = metrics_rx.recv() => send(socket, Message::Text(value.to_string().into())).await?,
            _=heartbeat.tick()=>{
                let transferring = upload_limit.available_permits() == 0 || download_limit.available_permits() == 0;
                let heartbeat_limit = if transferring { 600 } else { 90 };
                if last_received.elapsed()>Duration::from_secs(heartbeat_limit){return Err("HEARTBEAT_TIMEOUT");}
                send(socket,Message::Ping(Vec::new().into())).await?;
            },
            message=socket.recv()=>{
                let message=message.ok_or("DISCONNECTED")?.map_err(|_|"PROTOCOL_ERROR")?;
                last_received=Instant::now();
                {
                    let mut logins = state.logins.lock().await;
                    let login = logins.get_mut(login_hash).filter(|login| login.expires > Instant::now()).ok_or("SESSION_EXPIRED")?;
                    login.expires = Instant::now() + Duration::from_secs(state.config.session_secs);
                }
                match message{
                    Message::Text(text)=>match serde_json::from_str::<ClientMessage>(&text).map_err(|_|"PROTOCOL_ERROR")?{
                        ClientMessage::Input{data}=>{tokio::time::timeout(Duration::from_secs(5),connection.channel.data(data.as_bytes())).await.map_err(|_|"BACKPRESSURE_TIMEOUT")?.map_err(|_|"DISCONNECTED")?;},
                        ClientMessage::Resize{cols,rows}=>{if !model::valid_size(cols,rows){return Err("INVALID_SIZE");}tokio::time::timeout(Duration::from_secs(5),connection.channel.window_change(cols,rows,0,0)).await.map_err(|_|"BACKPRESSURE_TIMEOUT")?.map_err(|_|"DISCONNECTED")?;},
                        ClientMessage::Ping{}=>send(socket,Message::Text(json!({"type":"pong"}).to_string().into())).await?,
                    },
                    Message::Binary(data)=>{tokio::time::timeout(Duration::from_secs(5),connection.channel.data(data.as_ref())).await.map_err(|_|"BACKPRESSURE_TIMEOUT")?.map_err(|_|"DISCONNECTED")?;},
                    Message::Ping(data)=>send(socket,Message::Pong(data)).await?,
                    Message::Pong(_)=>{},Message::Close(_)=>return Ok(()),
                }
            },
            message=connection.channel.wait()=>match message{
                Some(ChannelMsg::Data{data})|Some(ChannelMsg::ExtendedData{data,..})=>send(socket,Message::Binary(data.to_vec().into())).await?,
                None|Some(ChannelMsg::Close)|Some(ChannelMsg::Eof)=>return Ok(()),
                Some(ChannelMsg::ExitSignal{..})=>return Err("REMOTE_EXIT"),
                _=>{},
            }
        }
    }
}
