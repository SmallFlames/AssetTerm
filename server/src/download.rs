//! Read-only remote directory browsing for the active SSH session.
use crate::{ApiError, AppState, terminal};
use axum::{
    Extension, Form, Json,
    body::Body,
    extract::{
        Path, Query, State, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    http::{HeaderMap, Method, StatusCode, header},
    response::Response,
};
use futures_util::SinkExt;
use russh_sftp::client::SftpSession;
use serde::Deserialize;
use serde_json::{Value, json};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::compat::TokioAsyncReadCompatExt;

#[derive(Deserialize)]
pub struct DirectoryQuery {
    path: String,
}

fn valid_directory(path: &str) -> bool {
    path.starts_with('/') && path.len() <= 4096 && !path.chars().any(char::is_control)
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && name.len() <= 255
        && !name.contains('\u{fffd}')
        && !name
            .chars()
            .any(|c| c.is_control() || c == '/' || c == '\\')
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Selection {
    directory: String,
    names: Vec<String>,
}

struct Item {
    remote: String,
    archive: String,
    directory: bool,
    size: u64,
    modified: Option<u32>,
}

fn unchanged(item: &Item, metadata: &russh_sftp::protocol::FileAttributes) -> bool {
    metadata.size == Some(item.size) && (item.modified.is_none() || item.modified == metadata.mtime)
}

async fn write_file<W: tokio::io::AsyncWrite + Unpin>(
    sftp: &SftpSession,
    item: &Item,
    output: &mut W,
) -> Result<(), &'static str> {
    let mut file = sftp
        .open(item.remote.as_str())
        .await
        .map_err(|_| "REMOTE_READ_FAILED")?;
    if !unchanged(
        item,
        &file.metadata().await.map_err(|_| "REMOTE_READ_FAILED")?,
    ) {
        return Err("REMOTE_CHANGED");
    }
    let copied = tokio::io::copy(&mut file, output)
        .await
        .map_err(|_| "REMOTE_READ_FAILED")?;
    if copied != item.size
        || !unchanged(
            item,
            &file.metadata().await.map_err(|_| "REMOTE_READ_FAILED")?,
        )
    {
        return Err("REMOTE_CHANGED");
    }
    Ok(())
}

#[derive(Deserialize)]
pub struct NativeSelection {
    directory: String,
    names: String,
}

fn disposition(name: &str) -> String {
    let encoded = name
        .as_bytes()
        .iter()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(b) {
                (*b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect::<String>();
    format!("attachment; filename=\"assetterm-download\"; filename*=UTF-8''{encoded}")
}

fn download_config() -> russh_sftp::client::Config {
    let mut config = russh_sftp::client::Config::default();
    config.request_timeout_secs = 120;
    config
}

// Build ZIP64 archives directly into a bounded stream; no archive is staged in
// memory or on the backend filesystem. A change during transfer is an error.
async fn write_archive<W: tokio::io::AsyncWrite + Unpin>(
    sftp: &SftpSession,
    items: &[Item],
    output: W,
) -> Result<(), &'static str> {
    use async_zip::{Compression, ZipEntryBuilder, tokio::write::ZipFileWriter};
    let mut zip = ZipFileWriter::with_tokio(output).force_zip64();
    for item in items {
        let name = if item.directory {
            format!("{}/", item.archive)
        } else {
            item.archive.clone()
        };
        let builder = ZipEntryBuilder::new(name.into(), Compression::Stored);
        if item.directory {
            zip.write_entry_whole(builder, &[])
                .await
                .map_err(|_| "ARCHIVE_FAILED")?;
        } else {
            let file = sftp
                .open(item.remote.as_str())
                .await
                .map_err(|_| "REMOTE_READ_FAILED")?;
            if !unchanged(
                item,
                &file.metadata().await.map_err(|_| "REMOTE_READ_FAILED")?,
            ) {
                return Err("REMOTE_CHANGED");
            }
            let mut source = file.compat();
            let mut entry = zip
                .write_entry_stream(builder)
                .await
                .map_err(|_| "ARCHIVE_FAILED")?;
            let copied = futures_lite::io::copy(&mut source, &mut entry)
                .await
                .map_err(|_| "REMOTE_READ_FAILED")?;
            if copied != item.size
                || !unchanged(
                    item,
                    &source
                        .get_ref()
                        .metadata()
                        .await
                        .map_err(|_| "REMOTE_READ_FAILED")?,
                )
            {
                return Err("REMOTE_CHANGED");
            }
            entry.close().await.map_err(|_| "ARCHIVE_FAILED")?;
        }
    }
    zip.close().await.map_err(|_| "ARCHIVE_FAILED")?;
    Ok(())
}

async fn scan(
    sftp: &SftpSession,
    selection: &Selection,
) -> Result<Vec<Item>, (String, &'static str)> {
    if !valid_directory(&selection.directory)
        || selection.names.is_empty()
        || selection.names.len() > 1000
        || selection.names.iter().any(|name| !valid_name(name))
        || selection
            .names
            .iter()
            .collect::<std::collections::HashSet<_>>()
            .len()
            != selection.names.len()
    {
        return Err((String::new(), "所选目录或文件名无效。"));
    }
    let mut pending: Vec<(String, String, usize)> = selection
        .names
        .iter()
        .rev()
        .map(|name| {
            (
                format!("{}/{}", selection.directory.trim_end_matches('/'), name),
                name.clone(),
                0,
            )
        })
        .collect();
    let mut output = Vec::new();
    while let Some((remote, archive, depth)) = pending.pop() {
        if depth > 64 || output.len() + pending.len() >= 100_000 {
            return Err((archive, "目录层级或文件数量过多。"));
        }
        let metadata = sftp.symlink_metadata(remote.as_str()).await.map_err(|_| {
            (
                archive.clone(),
                "无法读取文件信息，请检查权限或文件是否存在。",
            )
        })?;
        if metadata.is_symlink() {
            return Err((archive, "暂不支持下载符号链接，请选择其实际文件。"));
        }
        if metadata.is_dir() {
            let entries = sftp
                .read_dir(remote.as_str())
                .await
                .map_err(|_| (archive.clone(), "无法读取目录，请检查权限。"))?;
            output.push(Item {
                remote: remote.clone(),
                archive: archive.clone(),
                directory: true,
                size: 0,
                modified: metadata.mtime,
            });
            for entry in entries {
                let name = entry.file_name().to_string();
                if !valid_name(&name) {
                    return Err((archive.clone(), "目录包含无法安全处理的文件名。"));
                }
                pending.push((
                    format!("{remote}/{name}"),
                    format!("{archive}/{name}"),
                    depth + 1,
                ));
            }
        } else if metadata.is_regular() {
            let size = metadata
                .size
                .ok_or_else(|| (archive.clone(), "无法确定文件大小。"))?;
            let mut file = sftp
                .open(remote.as_str())
                .await
                .map_err(|_| (archive.clone(), "无法读取文件，请检查权限。"))?;
            file.metadata()
                .await
                .map_err(|_| (archive.clone(), "无法检查文件信息，请检查权限。"))?;
            if size > 0 {
                let mut probe = [0u8; 1];
                file.read_exact(&mut probe)
                    .await
                    .map_err(|_| (archive.clone(), "无法读取文件，请检查权限。"))?;
            }
            output.push(Item {
                remote,
                archive,
                directory: false,
                size,
                modified: metadata.mtime,
            });
        } else {
            return Err((archive, "暂不支持下载此类型的文件。"));
        }
    }
    Ok(output)
}

pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(query): Query<DirectoryQuery>,
) -> Result<Json<Value>, ApiError> {
    if !valid_directory(&query.path) {
        return Err(ApiError::bad("INVALID_DIRECTORY"));
    }
    let session = terminal::owned(&state, &headers, &id, &Method::GET).await?;
    let _permit = session
        .browse_limit
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError::limited())?;
    if session.cancel.is_cancelled() {
        return Err(ApiError::bad("SESSION_NOT_READY"));
    }
    let sender = session
        .upload_channels
        .lock()
        .await
        .clone()
        .ok_or_else(|| ApiError::bad("SESSION_NOT_READY"))?;
    let (tx, rx) = tokio::sync::oneshot::channel();
    sender.try_send(tx).map_err(|_| ApiError::limited())?;
    let channel = tokio::select! {
        _ = session.cancel.cancelled() => return Err(ApiError::bad("SESSION_NOT_READY")),
        result = tokio::time::timeout(Duration::from_secs(6), rx) => result.ok().and_then(Result::ok).flatten().ok_or_else(|| ApiError::bad("SFTP_UNAVAILABLE"))?,
    };
    let sftp = tokio::time::timeout(Duration::from_secs(10), async {
        channel.request_subsystem(true, "sftp").await.ok()?;
        SftpSession::new_with_config(channel.into_stream(), download_config())
            .await
            .ok()
    })
    .await
    .ok()
    .flatten()
    .ok_or_else(|| ApiError::bad("SFTP_UNAVAILABLE"))?;
    let entries = tokio::select! {
        _ = session.cancel.cancelled() => return Err(ApiError::bad("SESSION_NOT_READY")),
        result = tokio::time::timeout(Duration::from_secs(15), sftp.read_dir(query.path.as_str())) => result.map_err(|_| ApiError::bad("SFTP_TIMEOUT"))?.map_err(|_| ApiError { status: StatusCode::FORBIDDEN, code: "DIRECTORY_UNAVAILABLE" })?,
    };
    let mut result = Vec::new();
    let mut unsupported_names = 0usize;
    let mut truncated = false;
    for entry in entries {
        if result.len() == 10_000 {
            truncated = true;
            break;
        }
        let name = entry.file_name().to_string();
        if name.is_empty()
            || name == "."
            || name == ".."
            || name.contains('\u{fffd}')
            || name
                .chars()
                .any(|c| c.is_control() || c == '/' || c == '\\')
        {
            unsupported_names += 1;
            continue;
        }
        let attrs = entry.metadata();
        let kind = if attrs.is_symlink() {
            "symlink"
        } else if attrs.is_dir() {
            "directory"
        } else if attrs.is_regular() {
            "file"
        } else {
            "other"
        };
        result.push(json!({"name":name,"kind":kind,"size":attrs.size,"modified":attrs.mtime}));
    }
    let _ = tokio::time::timeout(Duration::from_secs(2), sftp.close()).await;
    crate::business_log::result(json!({"returned_count":result.len(),"unsupported_names":unsupported_names,"truncated":truncated}));
    Ok(Json(
        json!({"path":query.path,"entries":result,"unsupported_names":unsupported_names,"truncated":truncated}),
    ))
}

pub async fn preflight(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(selection): Json<Selection>,
) -> Result<Json<Value>, ApiError> {
    let session = terminal::owned(&state, &headers, &id, &Method::POST).await?;
    let _permit = session
        .browse_limit
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError::limited())?;
    let sender = session
        .upload_channels
        .lock()
        .await
        .clone()
        .ok_or_else(|| ApiError::bad("SESSION_NOT_READY"))?;
    let (tx, rx) = tokio::sync::oneshot::channel();
    sender.try_send(tx).map_err(|_| ApiError::limited())?;
    let channel = tokio::select! {
        _ = session.cancel.cancelled() => return Err(ApiError::bad("SESSION_NOT_READY")),
        result = tokio::time::timeout(Duration::from_secs(6), rx) => result.ok().and_then(Result::ok).flatten().ok_or_else(|| ApiError::bad("SFTP_UNAVAILABLE"))?,
    };
    let sftp = tokio::time::timeout(Duration::from_secs(10), async {
        channel.request_subsystem(true, "sftp").await.ok()?;
        SftpSession::new_with_config(channel.into_stream(), download_config())
            .await
            .ok()
    })
    .await
    .ok()
    .flatten()
    .ok_or_else(|| ApiError::bad("SFTP_UNAVAILABLE"))?;
    let result = tokio::select! {
        _ = session.cancel.cancelled() => return Err(ApiError::bad("SESSION_NOT_READY")),
        result = tokio::time::timeout(Duration::from_secs(120), scan(&sftp, &selection)) => result.map_err(|_| ApiError::bad("SFTP_TIMEOUT"))?,
    };
    let _ = tokio::time::timeout(Duration::from_secs(2), sftp.close()).await;
    Ok(Json(match result {
        Ok(items) => {
            crate::business_log::result(json!({"passed":true,"count":items.len(),"bytes":items.iter().map(|item| item.size).fold(0u64,u64::saturating_add),"archive":items.iter().any(|item| item.directory)}));
            json!({"ok":true,"count":items.len(),"bytes":items.iter().map(|item| item.size).fold(0u64, u64::saturating_add),"archive":items.iter().any(|item| item.directory)})
        }
        Err((name, message)) => {
            crate::business_log::outcome("Preflight failed");
            crate::business_log::result(json!({"passed":false,"name":"[REDACTED]","reason":"Remote file preflight failed"}));
            json!({"ok":false,"name":name,"message":message})
        },
    }))
}

pub async fn upgrade(
    State(state): State<AppState>,
    Extension(request_id): Extension<crate::logging::RequestId>,
    headers: HeaderMap,
    Path(id): Path<String>,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    crate::auth::check_origin(&headers, &state.config.origin)?;
    let session = terminal::owned(&state, &headers, &id, &Method::GET).await?;
    let permit = session
        .download_limit
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError::limited())?;
    if session.cancel.is_cancelled() || session.upload_channels.lock().await.is_none() {
        return Err(ApiError::bad("SESSION_NOT_READY"));
    }
    let slot=crate::account::TransferSlot::acquire(&state,&session.login_hash).await?;
    let failed_request = request_id.clone();
    Ok(ws
        .max_message_size(64 * 1024)
        .on_failed_upgrade(move |_| crate::logging::websocket(&failed_request, "download_upgrade_failed", "Download WebSocket upgrade failed.", Some("UPGRADE_FAILED"), None, None))
        .on_upgrade(move |socket| async move {
            crate::logging::websocket(&request_id, "download_started", "Download channel opened.", None, None, None);
            let started = std::time::Instant::now();
            let outcome = download(socket, session, (permit,slot),&request_id).await;
            crate::logging::websocket(&request_id, "download_finished", "Download channel closed.", outcome.as_ref().err().copied(), Some(started.elapsed().as_millis()), outcome.ok());
        }))
}

pub async fn native_download(
    State(state): State<AppState>,
    Extension(request_id): Extension<crate::logging::RequestId>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(form): Form<NativeSelection>,
) -> Result<Response, ApiError> {
    let names = serde_json::from_str(&form.names).map_err(|_| ApiError::bad("INVALID_REQUEST"))?;
    let selection = Selection {
        directory: form.directory,
        names,
    };
    let session = terminal::owned(&state, &headers, &id, &Method::POST).await?;
    let permit = session
        .download_limit
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError::limited())?;
    let permit=(permit,crate::account::TransferSlot::acquire(&state,&session.login_hash).await?);
    let sender = session
        .upload_channels
        .lock()
        .await
        .clone()
        .ok_or_else(|| ApiError::bad("SESSION_NOT_READY"))?;
    let (tx, rx) = tokio::sync::oneshot::channel();
    sender.try_send(tx).map_err(|_| ApiError::limited())?;
    let channel = tokio::select! {
        _ = session.cancel.cancelled() => return Err(ApiError::bad("SESSION_NOT_READY")),
        result = tokio::time::timeout(Duration::from_secs(6), rx) => result.ok().and_then(Result::ok).flatten().ok_or_else(|| ApiError::bad("SFTP_UNAVAILABLE"))?,
    };
    let sftp = tokio::time::timeout(Duration::from_secs(10), async {
        channel.request_subsystem(true, "sftp").await.ok()?;
        SftpSession::new_with_config(channel.into_stream(), download_config())
            .await
            .ok()
    })
    .await
    .ok()
    .flatten()
    .ok_or_else(|| ApiError::bad("SFTP_UNAVAILABLE"))?;
    let items = tokio::select! {
        _ = session.cancel.cancelled() => return Err(ApiError::bad("SESSION_NOT_READY")),
        result = tokio::time::timeout(Duration::from_secs(120), scan(&sftp, &selection)) => result.map_err(|_| ApiError::bad("SFTP_TIMEOUT"))?.map_err(|_| ApiError::bad("REMOTE_UNAVAILABLE"))?,
    };
    let archive = items.iter().any(|item| item.directory) || items.len() != 1;
    crate::business_log::result(json!({"selected_items":items.len(),"archive":archive}));
    let name = if archive {
        "assetterm-download.zip".to_owned()
    } else {
        items[0].archive.clone()
    };
    let (reader, mut writer) = tokio::io::duplex(1024 * 1024);
    let producer = tokio::spawn(async move {
        let result = if archive {
            write_archive(&sftp, &items, &mut writer).await
        } else {
            write_file(&sftp, &items[0], &mut writer).await
        };
        let _ = writer.shutdown().await;
        let _ = sftp.close().await;
        result
    });
    let cancel = session.cancel.clone();
    let activity = session.upload_activity.clone();
    crate::logging::websocket(&request_id,"native_download_started","Native download stream opened.",None,None,None);
    let tracker = NativeTransferLog { request_id, started:std::time::Instant::now(), bytes:0, finished:false };
    let stream = futures_util::stream::unfold(
        (
            reader,
            ProducerGuard(Some(producer)),
            permit,
            cancel,
            activity,
            tracker,
        ),
        |(mut reader, mut producer, permit, cancel, activity, mut tracker)| async move {
            if producer.0.is_none() {
                return None;
            }
            let mut buffer = vec![0; 64 * 1024];
            let read = tokio::select! { _ = cancel.cancelled() => Err(std::io::Error::other("session closed")), result = tokio::time::timeout(Duration::from_secs(120), reader.read(&mut buffer)) => result.unwrap_or_else(|_| Err(std::io::Error::other("download timed out"))) };
            match read {
                Ok(0) => match producer.0.take().unwrap().await {
                    Ok(Ok(())) => { tracker.finish(None); None },
                    _ => {
                        tracker.finish(Some("REMOTE_READ_FAILED"));
                        Some((Err(std::io::Error::other("remote download failed")),
                            (reader, producer, permit, cancel, activity, tracker)))
                    },
                },
                Ok(n) => {
                    buffer.truncate(n);
                    activity.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    tracker.bytes = tracker.bytes.saturating_add(n as u64);
                    Some((Ok(buffer), (reader, producer, permit, cancel, activity, tracker)))
                }
                Err(error) => {
                    if let Some(task) = producer.0.take() {
                        task.abort();
                    }
                    tracker.finish(Some("STREAM_ABORTED"));
                    Some((Err(error), (reader, producer, permit, cancel, activity, tracker)))
                }
            }
        },
    );
    let mut response = Response::new(Body::from_stream(stream));
    response.headers_mut().insert(
        header::CONTENT_DISPOSITION,
        disposition(&name)
            .parse()
            .map_err(|_| ApiError::bad("INVALID_REQUEST"))?,
    );
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        if archive {
            "application/zip"
        } else {
            "application/octet-stream"
        }
        .parse()
        .unwrap(),
    );
    Ok(response)
}

struct NativeTransferLog {
    request_id:crate::logging::RequestId,
    started:std::time::Instant,
    bytes:u64,
    finished:bool,
}
impl NativeTransferLog {
    fn finish(&mut self, reason:Option<&'static str>) {
        if self.finished { return; }
        self.finished = true;
        crate::logging::websocket(&self.request_id,"native_download_finished","Native download stream finished.",reason,Some(self.started.elapsed().as_millis()),Some(self.bytes));
    }
}
impl Drop for NativeTransferLog {
    fn drop(&mut self) {
        if !self.finished {
            crate::logging::websocket(&self.request_id,"native_download_interrupted","Native download stream dropped.",Some("STREAM_ABORTED"),Some(self.started.elapsed().as_millis()),Some(self.bytes));
        }
    }
}

async fn download(
    mut socket: WebSocket,
    session: std::sync::Arc<terminal::LiveSession>,
    permit: (tokio::sync::OwnedSemaphorePermit,crate::account::TransferSlot),
    request_id: &crate::logging::RequestId,
) -> Result<u64, &'static str> {
    let outcome = download_inner(&mut socket, &session,request_id).await;
    drop(permit);
    let message = match outcome {
        Ok(bytes) => json!({"type":"complete","bytes":bytes}),
        Err(code) => json!({"type":"error","code":code}),
    };
    let _ = tokio::time::timeout(
        Duration::from_secs(2),
        socket.send(Message::Text(message.to_string().into())),
    )
    .await;
    let _ = socket.close().await;
    outcome
}

async fn download_inner(
    socket: &mut WebSocket,
    session: &terminal::LiveSession,
    request_id: &crate::logging::RequestId,
) -> Result<u64, &'static str> {
    let first = tokio::select! {
        _ = session.cancel.cancelled() => return Err("SESSION_CLOSED"),
        result = tokio::time::timeout(Duration::from_secs(15), socket.recv()) => result.map_err(|_| "TIMEOUT")?,
    };
    let selection: Selection = match first {
        Some(Ok(Message::Text(text))) => {
            let parsed:Value = serde_json::from_str(&text).unwrap_or(Value::Null);
            crate::logging::transfer_parameters(request_id,session,false,&parsed);
            serde_json::from_value(parsed).map_err(|_| "INVALID_REQUEST")?
        }
        _ => return Err("INVALID_REQUEST"),
    };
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
        result = tokio::time::timeout(Duration::from_secs(6), rx) => result.ok().and_then(Result::ok).flatten().ok_or("SFTP_UNAVAILABLE")?,
    };
    let sftp = tokio::time::timeout(Duration::from_secs(10), async {
        channel.request_subsystem(true, "sftp").await.ok()?;
        SftpSession::new_with_config(channel.into_stream(), download_config())
            .await
            .ok()
    })
    .await
    .ok()
    .flatten()
    .ok_or("SFTP_UNAVAILABLE")?;
    let items = tokio::select! {
        _ = session.cancel.cancelled() => return Err("SESSION_CLOSED"),
        message = socket.recv() => match message { Some(Ok(Message::Text(value))) if value == "cancel" => return Err("CANCELLED"), _ => return Err("DISCONNECTED") },
        result = tokio::time::timeout(Duration::from_secs(120), scan(&sftp, &selection)) => result.map_err(|_| "TIMEOUT")?.map_err(|_| "REMOTE_UNAVAILABLE")?,
    };
    let archive = items.iter().any(|item| item.directory) || items.len() != 1;
    let size = if archive { None } else { Some(items[0].size) };
    socket
        .send(Message::Text(
            json!({"type":"ready","size":size,"archive":archive})
                .to_string()
                .into(),
        ))
        .await
        .map_err(|_| "DISCONNECTED")?;
    let (mut reader, mut writer) = tokio::io::duplex(1024 * 1024);
    let producer = tokio::spawn(async move {
        let result = if archive {
            write_archive(&sftp, &items, &mut writer).await
        } else {
            write_file(&sftp, &items[0], &mut writer).await
        };
        let _ = writer.shutdown().await;
        let _ = sftp.close().await;
        result
    });
    let mut guard = ProducerGuard(Some(producer));
    let mut sent = 0u64;
    let mut acknowledged = 0u64;
    let mut eof = false;
    let mut buffer = vec![0u8; 64 * 1024];
    while !eof || acknowledged < sent {
        tokio::select! {
            _ = session.cancel.cancelled() => return Err("SESSION_CLOSED"),
            result = tokio::time::timeout(Duration::from_secs(600), socket.recv()) => {
                let message = result.map_err(|_| "TIMEOUT")?.ok_or("DISCONNECTED")?.map_err(|_| "DISCONNECTED")?;
                match message {
                    Message::Text(value) if value == "cancel" => return Err("CANCELLED"),
                    Message::Text(value) => {
                        let ack = serde_json::from_str::<Value>(&value).ok().and_then(|v| v.get("ack").and_then(Value::as_u64)).ok_or("INVALID_REQUEST")?;
                        if ack < acknowledged || ack > sent { return Err("INVALID_REQUEST"); }
                        acknowledged = ack;
                        session.upload_activity.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    },
                    Message::Close(_) => return Err("CANCELLED"),
                    _ => return Err("INVALID_REQUEST"),
                }
            },
            result = reader.read(&mut buffer), if !eof && sent - acknowledged < 2 * 1024 * 1024 => {
                let count = result.map_err(|_| "REMOTE_READ_FAILED")?;
                if count == 0 { eof = true; } else {
                    tokio::select! {
                        _ = session.cancel.cancelled() => return Err("SESSION_CLOSED"),
                        result = tokio::time::timeout(Duration::from_secs(120), socket.send(Message::Binary(buffer[..count].to_vec().into()))) => result.map_err(|_| "TIMEOUT")?.map_err(|_| "DISCONNECTED")?,
                    }
                    sent += count as u64;
                }
            },
        }
    }
    guard
        .0
        .take()
        .unwrap()
        .await
        .map_err(|_| "REMOTE_READ_FAILED")??;
    Ok(sent)
}

struct ProducerGuard(Option<tokio::task::JoinHandle<Result<(), &'static str>>>);
impl Drop for ProducerGuard {
    fn drop(&mut self) {
        if let Some(task) = self.0.take() {
            task.abort();
        }
    }
}
