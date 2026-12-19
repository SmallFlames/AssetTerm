use crate::{ApiError, AppState, auth, terminal};
use axum::{
    Extension,
    extract::{
        Path, State, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    http::{HeaderMap, Method, StatusCode},
    response::Response,
};
use futures_util::SinkExt;
use russh_sftp::{client::SftpSession, protocol::OpenFlags};
use serde::Deserialize;
use serde_json::json;
use std::{sync::Arc, time::Duration};
use tokio::io::AsyncWriteExt;

const MAX_CHUNK: usize = 32 * 1024;
const REPORT_INTERVAL: u64 = 256 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UploadRequest {
    #[serde(default)]
    overwrite_confirmed: bool,
    directory: String,
    name: String,
    size: u64,
    #[serde(default = "legacy_protocol")]
    protocol: u8,
}
fn legacy_protocol() -> u8 {
    1
}

fn valid_path(request: &UploadRequest) -> bool {
    let dir = &request.directory;
    let name = &request.name;
    dir.starts_with('/')
        && dir.len() <= 4096
        && !dir.chars().any(char::is_control)
        && !name.is_empty()
        && name.len() <= 255
        && name != "."
        && name != ".."
        && !name
            .chars()
            .any(|c| c.is_control() || c == '/' || c == '\\')
        && matches!(request.protocol, 1 | 2)
}

pub async fn upgrade(
    State(s): State<AppState>,
    Extension(request_id): Extension<crate::logging::RequestId>,
    headers: HeaderMap,
    Path(id): Path<String>,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    auth::check_origin(&headers, &s.config.origin)?;
    let session = terminal::owned(&s, &headers, &id, &Method::GET).await?;
    let slot=crate::account::TransferSlot::acquire(&s,&session.login_hash).await?;
    let permit = session
        .upload_limit
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError::limited())?;
    if session.cancel.is_cancelled() || session.upload_channels.lock().await.is_none() {
        return Err(ApiError {
            status: StatusCode::CONFLICT,
            code: "SESSION_NOT_READY",
        });
    }
    let failed_request = request_id.clone();
    Ok(ws
        .max_message_size(65536)
        .max_frame_size(65536)
        .on_failed_upgrade(move |_| crate::logging::websocket(&failed_request, "upload_upgrade_failed", "Upload WebSocket upgrade failed.", Some("UPGRADE_FAILED"), None, None))
        .on_upgrade(move |socket| async move {
            crate::logging::websocket(&request_id, "upload_started", "Upload channel opened.", None, None, None);
            let started = std::time::Instant::now();
            let (reason,bytes) = upload(socket, session, permit,slot,&request_id).await;
            crate::logging::websocket(&request_id, "upload_finished", "Upload channel closed.", reason, Some(started.elapsed().as_millis()), bytes);
        }))
}

async fn report(socket: &mut WebSocket, value: serde_json::Value) {
    let _ = tokio::time::timeout(
        Duration::from_secs(5),
        socket.send(Message::Text(value.to_string().into())),
    )
    .await;
}

async fn upload(
    mut socket: WebSocket,
    session: Arc<terminal::LiveSession>,
    permit: tokio::sync::OwnedSemaphorePermit,
    slot: crate::account::TransferSlot,
    request_id: &crate::logging::RequestId,
) -> (Option<&'static str>,Option<u64>) {
    let outcome = transfer(&mut socket, &session,slot.confirm(),request_id).await;
    let reason = outcome.as_ref().err().copied();
    let bytes = outcome.as_ref().ok().map(|(_,bytes)| *bytes);
    drop(slot);
    if let Err(code) = &outcome {
        crate::logging::event("WARN", "upload_stopped", "File upload stopped.", Some(&session.id), Some(code));
    }
    // The next file may begin as soon as the client receives completion.
    drop(permit);
    match outcome {
        Ok((cleanup_failed,_)) => {
            report(
                &mut socket,
                json!({"type":"complete","cleanup_failed":cleanup_failed}),
            )
            .await
        }
        Err(code) => report(&mut socket, json!({"type":"error","code":code})).await,
    }
    let _ = socket.close().await;
    (reason,bytes)
}

async fn transfer(
    socket: &mut WebSocket,
    session: &terminal::LiveSession,
    confirm: bool,
    request_id: &crate::logging::RequestId,
) -> Result<(bool,u64), &'static str> {
    let first = tokio::select! {
        _ = session.cancel.cancelled() => return Err("SESSION_CLOSED"),
        result = tokio::time::timeout(Duration::from_secs(15), socket.recv()) => result.map_err(|_| "TIMEOUT")?,
    };
    let request: UploadRequest = match first {
        Some(Ok(Message::Text(value))) => {
            let parsed:serde_json::Value = serde_json::from_str(&value).unwrap_or(serde_json::Value::Null);
            crate::logging::transfer_parameters(request_id,session,true,&parsed);
            serde_json::from_value(parsed).map_err(|_| "INVALID_REQUEST")?
        }
        _ => return Err("INVALID_REQUEST"),
    };
    if confirm && !request.overwrite_confirmed {
        return Err("OVERWRITE_CONFIRMATION_REQUIRED");
    }
    if !valid_path(&request) {
        return Err("INVALID_REQUEST");
    }
    let sender = session
        .upload_channels
        .lock()
        .await
        .clone()
        .ok_or("SESSION_CLOSED")?;
    let (tx, rx) = tokio::sync::oneshot::channel();
    sender.try_send(tx).map_err(|_| "BUSY")?;
    let channel = tokio::select! {
        _ = session.cancel.cancelled() => return Err("SESSION_CLOSED"),
        result = tokio::time::timeout(Duration::from_secs(6), rx) => result.map_err(|_| "SFTP_UNAVAILABLE")?.map_err(|_| "SFTP_UNAVAILABLE")?.ok_or("SFTP_UNAVAILABLE")?,
    };
    let sftp = tokio::time::timeout(Duration::from_secs(10), async {
        channel.request_subsystem(true, "sftp").await.ok()?;
        SftpSession::new(channel.into_stream()).await.ok()
    })
    .await
    .map_err(|_| "SFTP_UNAVAILABLE")?
    .ok_or("SFTP_UNAVAILABLE")?;
    sftp.set_timeout(120);
    let dir = request.directory.trim_end_matches('/');
    let dir = if dir.is_empty() { "/" } else { dir };
    let prefix = if dir == "/" {
        "/".to_owned()
    } else {
        format!("{dir}/")
    };
    let temp = format!("{prefix}.assetterm-upload-{}", uuid::Uuid::new_v4());
    let target = format!("{prefix}{}", request.name);
    let mut file = sftp
        .open_with_flags(
            temp.as_str(),
            OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::EXCLUDE,
        )
        .await
        .map_err(|_| "DESTINATION_UNAVAILABLE")?;
    report(socket, json!({"type":"ready"})).await;
    let mut received = 0u64;
    let mut last_reported = 0u64;
    let result: Result<(), &'static str> = loop {
        let message = tokio::select! {
            _ = session.cancel.cancelled() => break Err("SESSION_CLOSED"),
            result = tokio::time::timeout(Duration::from_secs(600), socket.recv()) => match result { Ok(value) => value, Err(_) => break Err("TIMEOUT") },
        };
        match message {
            Some(Ok(Message::Binary(chunk)))
                if !chunk.is_empty()
                    && chunk.len() <= MAX_CHUNK
                    && received
                        .checked_add(chunk.len() as u64)
                        .is_some_and(|next| next <= request.size) =>
            {
                let write = tokio::select! {
                    _ = session.cancel.cancelled() => break Err("SESSION_CLOSED"),
                    result = tokio::time::timeout(Duration::from_secs(120), file.write_all(&chunk)) => result,
                };
                if !matches!(write, Ok(Ok(()))) {
                    break Err("WRITE_FAILED");
                }
                received += chunk.len() as u64;
                session
                    .upload_activity
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if request.protocol == 1
                    || received - last_reported >= REPORT_INTERVAL
                    || received == request.size
                {
                    report(socket, json!({"type":"progress","received":received})).await;
                    last_reported = received;
                }
            }
            Some(Ok(Message::Text(value))) if value == "finish" && received == request.size => {
                break Ok(());
            }
            Some(Ok(Message::Text(value))) if value == "cancel" => break Err("CANCELLED"),
            Some(Ok(Message::Close(_))) | None => break Err("CANCELLED"),
            _ => break Err("INVALID_REQUEST"),
        }
    };
    let close = tokio::time::timeout(Duration::from_secs(120), file.close()).await;
    let result = result.and({
        if matches!(close, Ok(Ok(()))) {
            Ok(())
        } else {
            Err("WRITE_FAILED")
        }
    });
    let result = match result {
        Ok(()) if !session.cancel.is_cancelled() => publish(&sftp, &temp, &target).await,
        Ok(()) => Err("SESSION_CLOSED"),
        Err(code) => Err(code),
    };
    // A successful rename consumes the temporary name. On failure, remove
    // only our own temporary file; never delete the existing destination.
    if result.is_err() {
        let _ = tokio::time::timeout(Duration::from_secs(5), sftp.remove_file(temp.as_str())).await;
    }
    let _ = sftp.close().await;
    result.map(|_| (false,received))
}

async fn publish(sftp: &SftpSession, temp: &str, target: &str) -> Result<(), &'static str> {
    match tokio::time::timeout(Duration::from_secs(10), sftp.posix_rename(temp, target)).await {
        Ok(Ok(true)) => Ok(()),
        Ok(Ok(false)) => Err("SAFE_PUBLISH_UNSUPPORTED"),
        Ok(Err(_)) => Err("PUBLISH_FAILED"),
        Err(_) => Err("PUBLISH_UNCONFIRMED"),
    }
}
