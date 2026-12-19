//! Allowlisted, request-scoped business context for JSON Lines logs.
use axum::{body::{Body, Bytes}, extract::Request, http::{header, StatusCode}};
use futures_util::StreamExt;
use serde_json::{json, Map, Value};
use std::sync::{Arc, Mutex};

#[derive(Default, Clone)]
pub struct Details {
    pub parameters: Option<Value>,
    pub database_changes: Vec<Value>,
    pub outcome: Option<&'static str>,
    pub operation: Option<&'static str>,
    pub database_error: Option<Value>,
    pub result: Option<Value>,
}
pub type Shared = Arc<Mutex<Details>>;
tokio::task_local! { pub static REQUEST: Shared; }

pub fn committed(table: &'static str, action: &'static str, affected: Option<u64>, detail: Value) {
    let _ = REQUEST.try_with(|context| {
        if let Ok(mut context) = context.lock() {
            context.database_changes.push(json!({"table":table,"action":action,"affected_rows":affected,"details":detail}));
        }
    });
}
pub fn outcome(value: &'static str) {
    let _ = REQUEST.try_with(|context| if let Ok(mut context) = context.lock() { context.outcome = Some(value); });
}
pub fn result(value: Value) {
    let _ = REQUEST.try_with(|context| if let Ok(mut context) = context.lock() { context.result = Some(value); });
}
pub fn override_operation(value: &'static str) {
    let _ = REQUEST.try_with(|context| if let Ok(mut context) = context.lock() { context.operation = Some(value); });
}
pub fn sql_error(error: &sqlx::Error) {
    let data = match error {
        sqlx::Error::Database(db) => json!({"kind":"Database rejected request","sqlstate":db.code().as_deref(),"driver_code":db.try_downcast_ref::<sqlx::mysql::MySqlDatabaseError>().map(|e| e.number())}),
        sqlx::Error::Io(_) => json!({"kind":"Database network connection failed"}),
        sqlx::Error::PoolTimedOut => json!({"kind":"Database connection pool timed out"}),
        sqlx::Error::RowNotFound => json!({"kind":"Database record not found"}),
        _ => json!({"kind":"Database operation failed"}),
    };
    let _ = REQUEST.try_with(|context| if let Ok(mut context) = context.lock() { context.database_error = Some(data); });
}
pub fn asset(asset: &crate::model::Asset) -> Value {
    json!({"id":asset.id,"name":asset.name,"host":asset.host,"port":asset.port,
        "username":asset.username,"auth_type":asset.auth_type,"groups":asset.tags.0,
        "has_credentials":asset.has_credentials,"revision":asset.revision})
}
pub fn differences(before: &Value, after: &Value) -> Value {
    let mut changes = Map::new();
    if let (Some(before),Some(after)) = (before.as_object(),after.as_object()) {
        for (key,next) in after {
            if let Some(previous) = before.get(key) {
                if previous != next { changes.insert(key.clone(),json!({"before":previous,"after":next})); }
            }
        }
    }
    Value::Object(changes)
}

pub fn operation(method: &str, route: &str) -> &'static str {
    match (method,route) {
        ("GET" | "HEAD","/health") => "Check process health",
        ("GET" | "HEAD","/ready") => "Check database readiness",
        ("POST","/api/auth/login") => "User login",
        ("POST","/api/auth/logout") => "User logout",
        ("GET","/api/auth/me") => "Get current user",
        ("GET","/api/account/preferences") => "Get account preferences",
        ("PATCH","/api/account/preferences") => "Update account preferences",
        ("GET","/api/account/workspace") => "Get workspace favorites and recent items",
        ("PATCH","/api/account/workspace") => "Update workspace favorites and recent items",
        ("GET","/api/account/security") => "Get account security settings",
        ("POST","/api/account/security") => "Update account security settings",
        ("DELETE","/api/account/sessions/{id}") => "Revoke login session",
        ("GET","/api/activity") => "List activity history",
        ("PUT","/api/activity/{id}") => "Save activity record",
        ("DELETE","/api/activity/{id}") => "Delete activity record",
        ("GET","/api/assets") => "List assets",
        ("POST","/api/assets") => "Create asset",
        ("GET","/api/assets/{id}") => "Get asset details",
        ("PATCH","/api/assets/{id}") => "Update asset",
        ("DELETE","/api/assets/{id}") => "Delete asset",
        ("GET","/api/groups") => "List asset groups",
        ("POST","/api/groups") => "Create asset group",
        ("POST","/api/groups/import") => "Import legacy asset groups",
        ("DELETE","/api/groups/{id}") => "Delete asset group",
        ("POST","/api/host-trust/probe") => "Probe SSH host identity",
        ("POST","/api/host-trust/confirm") => "Confirm SSH host identity",
        ("POST","/api/host-trust/cancel") => "Cancel SSH host confirmation",
        ("GET","/api/sessions") => "List SSH sessions",
        ("POST","/api/sessions") => "Create SSH session",
        ("GET","/api/sessions/{id}") => "Get SSH session details",
        ("DELETE","/api/sessions/{id}") => "Close SSH session",
        ("GET","/api/sessions/{id}/directory") => "Browse remote directory",
        ("POST","/api/sessions/{id}/download-check") => "Check download permissions and files",
        ("POST","/api/sessions/{id}/download") => "Start browser download",
        ("GET","/ws/sessions/{id}") => "Open terminal channel",
        ("GET","/ws/sessions/{id}/upload") => "Open upload channel",
        ("GET","/ws/sessions/{id}/download") => "Open download channel",
        (_, "[static-or-unmatched]") => "Access static resource or unknown path",
        _ => "Access application page or unknown endpoint",
    }
}
pub fn reason(code: &str) -> &'static str {
    match code {
        "UNAUTHENTICATED" => "Session expired or credentials invalid",
        "ORIGIN_REJECTED" => "Request origin does not match configuration",
        "RATE_LIMITED" => "Request rate limit exceeded",
        "NOT_FOUND" => "Resource not found or access denied",
        "DATABASE_UNAVAILABLE" => "Database unavailable or operation failed",
        "INVALID_REQUEST" => "Invalid request or size limit exceeded",
        "INVALID_LOGIN" => "Invalid login parameters",
        "INVALID_ASSET" => "Invalid asset parameters",
        "INVALID_GROUP" => "Invalid group name",
        "GROUP_EXISTS" => "Group already exists",
        "GROUP_NOT_EMPTY" => "Group still contains assets",
        "GROUP_NOT_FOUND" => "Selected group does not exist",
        "REVISION_CONFLICT" | "WORKSPACE_CONFLICT" => "Data changed in another session",
        "REVISION_REQUIRED" => "Data revision is required",
        "ACCOUNT_CHANGED" => "Account does not match current user",
        "TOTP_REQUIRED" => "Two-factor authentication required",
        "INVALID_TOTP" => "Verification code invalid or already used",
        "INVALID_CURRENT_PASSWORD" => "Current password is incorrect",
        "INVALID_PASSWORD" => "New password does not meet requirements",
        "CREDENTIAL_KEY_UNAVAILABLE" => "Credential encryption key unavailable",
        "CREDENTIAL_DECRYPT_FAILED" => "Cannot read saved credentials",
        "CREDENTIALS_REQUIRED" => "SSH credentials required",
        "HOST_TRUST_CHANGED" | "HOST_KEY_MISMATCH" => "SSH host identity changed",
        "HOST_TRUST_EXPIRED" => "SSH host confirmation expired",
        "CONNECT_TIMEOUT" | "SFTP_TIMEOUT" => "Connection or remote file operation timed out",
        "SESSION_NOT_READY" => "SSH session is not ready or closed",
        "SESSION_ALREADY_ATTACHED" => "SSH session is attached to another terminal",
        "DIRECTORY_UNAVAILABLE" => "Remote directory unavailable",
        "SFTP_UNAVAILABLE" => "Remote file channel unavailable",
        "INVALID_WORKSPACE" => "Invalid workspace or asset not found",
        "INVALID_ACTIVITY" => "Invalid activity record",
        "INVALID_PREFERENCES" => "Invalid account preferences",
        "INVALID_DIRECTORY" => "Invalid remote directory",
        "INVALID_CONNECTION" => "Invalid SSH connection parameters",
        "HOST_VERIFICATION_FAILED" => "Host identity verification failed",
        "REAUTH_FAILED" => "Account reauthentication failed",
        "SETUP_EXPIRED" => "Two-factor setup expired",
        "SECURITY_CHANGED" => "Account security state changed",
        "REMOTE_UNAVAILABLE" | "REMOTE_READ_FAILED" => "Remote file unavailable or read failed",
        "WRITE_FAILED" => "Remote file write failed",
        "SAFE_PUBLISH_UNSUPPORTED" => "Remote server does not support safe replacement",
        "PUBLISH_FAILED" | "PUBLISH_UNCONFIRMED" => "Remote file publish failed or unconfirmed",
        "CANCELLED" => "Cancelled by user or connection closed",
        "DISCONNECTED" => "Connection disconnected",
        "SESSION_CLOSED" => "SSH session closed",
        "TIMEOUT" | "DATABASE_TIMEOUT" => "Operation timed out",
        "UPGRADE_FAILED" => "WebSocket upgrade failed",
        "STREAM_ABORTED" => "Download stream ended prematurely",
        "REQUEST_INTERRUPTED" => "Request interrupted before response",
        _ => "Operation failed; inspect error code",
    }
}

const MASK: &str = "[REDACTED]";
fn sensitive(key: &str, route: &str) -> bool {
    let key = key.to_ascii_lowercase();
    ["password","passphrase","private_key","secret","token","cookie","authorization","fingerprint"].iter().any(|v| key.contains(v))
        || key == "code" || key == "q"
        || (route.contains("download") && matches!(key.as_str(),"directory"|"path"|"names"))
        || (route.ends_with("/upload") && matches!(key.as_str(),"directory"|"name"))
        || (route.ends_with("/directory") && key == "path")
        || (route.starts_with("/api/activity") && matches!(key.as_str(),"name"|"message"))
}
fn known(key: &str, route:&str, depth:usize) -> bool {
    if depth == 0 {
        return match route {
            "/api/auth/login" => matches!(key,"username"|"password"|"code"),
            "/api/account/security" => matches!(key,"action"|"password"|"new_password"|"code"),
            "/api/account/preferences" => matches!(key,"username"|"changes"),
            "/api/account/workspace" => matches!(key,"username"|"revision"|"favorites"|"recent"),
            "/api/activity/{id}" => matches!(key,"username"|"record"),
            "/api/assets" | "/api/assets/{id}" => matches!(key,"q"|"name"|"host"|"port"|"username"|"auth_type"|"tags"|"credentials"|"clear_credentials"|"revision"),
            "/api/groups" => key == "name",
            "/api/groups/import" => key == "names",
            "/api/host-trust/probe" => key == "asset_id",
            "/api/host-trust/confirm" => matches!(key,"token"|"verified_fingerprint"|"password"),
            "/api/host-trust/cancel" => key == "token",
            "/api/sessions" => matches!(key,"asset_id"|"trust_token"|"auth_type"|"password"|"private_key"|"passphrase"|"cols"|"rows"|"term"),
            "/api/sessions/{id}/directory" => key == "path",
            "/api/sessions/{id}/download-check" | "/api/sessions/{id}/download" | "/ws/sessions/{id}/download" => matches!(key,"directory"|"names"),
            "/ws/sessions/{id}/upload" => matches!(key,"directory"|"name"|"size"|"overwrite_confirmed"|"protocol"),
            _ => false,
        };
    }
    if depth == 1 && matches!(route,"/api/assets"|"/api/assets/{id}") {
        return matches!(key,"password"|"private_key"|"passphrase");
    }
    if depth == 1 && route == "/api/account/preferences" {
        return matches!(key,"compact"|"blink"|"scrollback"|"info"|"tips"|"confirmTransfer"|"shortcuts"|"language"|"startup"|"zone"|"sidebar"|"theme"|"accent"|"family"|"cursor"|"copy"|"paste"|"multiline"|"timeout"|"heartbeat"|"reconnect"|"attempts"|"delay"|"concurrent"|"overwrite"|"retries"|"notifications"|"stationUpload"|"stationDownload"|"stationGrid"|"stationSort"|"fontSize");
    }
    if depth == 1 && route == "/api/activity/{id}" {
        return matches!(key,"id"|"session"|"host"|"user"|"asset"|"time"|"end"|"kind"|"name"|"status"|"direction"|"size"|"progress"|"speed"|"message");
    }
    false
}
fn sanitize(value: &Value, route: &str, depth: usize) -> Value {
    if depth > 8 { return json!("[REDACTED: nesting too deep]"); }
    match value {
        Value::Object(object) => {
            let mut out = Map::new();
            let mut unknown = 0usize;
            for (key,value) in object {
                if !known(key,route,depth) {
                    // Preserve recognizable sensitive field names even when sent to an
                    // unexpected endpoint; never emit their values.
                    if matches!(key.to_ascii_lowercase().as_str(), "password"|"passphrase"|"private_key"|"secret"|"token"|"cookie"|"authorization"|"fingerprint"|"code"|"new_password"|"current_password") {
                        out.insert(key.clone(), json!(MASK));
                    } else { unknown += 1; }
                    continue;
                }
                out.insert(key.clone(), if sensitive(key,route) {
                    if value.is_null() { Value::Null } else if let Some(items) = value.as_array() { json!({"value":MASK,"count":items.len()}) } else { json!(MASK) }
                } else if matches!(key.as_str(),"credentials"|"changes"|"record") && !value.is_object() {
                    json!(MASK)
                } else { sanitize(value,route,depth+1) });
            }
            if unknown > 0 { out.insert("_unknown_fields".into(),json!({"count":unknown,"value":MASK})); }
            Value::Object(out)
        }
        Value::Array(items) if items.len() > 1000 => json!({"items":items.iter().take(1000).map(|v| sanitize(v,route,depth+1)).collect::<Vec<_>>(),"total":items.len(),"omitted":items.len()-1000}),
        Value::Array(items) => Value::Array(items.iter().map(|v| sanitize(v,route,depth+1)).collect()),
        Value::String(text) if text.chars().count() > 1024 => json!(format!("{}...[TRUNCATED]",text.chars().take(1024).collect::<String>())),
        _ => value.clone(),
    }
}
pub fn sanitize_transfer(value:&Value, route:&str) -> Value {
    if value.is_object() { sanitize(value,route,0) } else { json!("[REDACTED: invalid format]") }
}

fn decode_component(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => { decoded.push(b' '); i += 1; }
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i+1..i+3]).ok()?;
                decoded.push(u8::from_str_radix(hex,16).ok()?);
                i += 3;
            }
            b'%' => return None,
            byte => { decoded.push(byte); i += 1; }
        }
    }
    String::from_utf8(decoded).ok()
}
fn parse_form(text: &str) -> Option<Value> {
    let mut values = Map::new();
    if text.is_empty() { return Some(Value::Object(values)); }
    for pair in text.split('&') {
        let (name,value) = pair.split_once('=').unwrap_or((pair,""));
        let (name,value) = (decode_component(name)?,Value::String(decode_component(value)?));
        if let Some(previous) = values.get_mut(&name) {
            if let Value::Array(items) = previous { items.push(value); }
            else { *previous = Value::Array(vec![previous.clone(),value]); }
        } else { values.insert(name,value); }
    }
    Some(Value::Object(values))
}
pub async fn capture(mut req: Request, route: &str, details: &Shared) -> Result<Request, StatusCode> {
    let mut params = Map::new();
    if req.uri().query().is_some() {
        params.insert("query".into(), req.uri().query().and_then(parse_form)
            .map(|v| sanitize(&v,route,0)).unwrap_or_else(|| json!("[REDACTED: parse failed]")));
    }
    let mut headers = Map::new();
    for name in ["cookie","authorization"] {
        if req.headers().contains_key(name) { headers.insert(name.into(),json!(MASK)); }
    }
    if !headers.is_empty() { params.insert("sensitive_headers".into(),Value::Object(headers)); }
    if let Ok(mut data) = details.lock() { data.parameters = Some(Value::Object(params.clone())); }
    let content = req.headers().get(header::CONTENT_TYPE).and_then(|h| h.to_str().ok()).unwrap_or("").to_ascii_lowercase();
    let parse = route.starts_with("/api/") && (content.starts_with("application/json") || content.starts_with("application/x-www-form-urlencoded"));
    if parse {
        let (parts, body) = req.into_parts();
        let mut stream = body.into_data_stream();
        let mut bytes = Vec::new();
        while let Some(chunk) = stream.next().await {
            let chunk = match chunk { Ok(chunk) => chunk, Err(_) => {
                params.insert("body".into(),json!("[REDACTED: read failed]"));
                if let Ok(mut data) = details.lock() { data.parameters = Some(Value::Object(params)); }
                return Err(StatusCode::BAD_REQUEST);
            }};
            if bytes.len().saturating_add(chunk.len()) > 96 * 1024 {
                params.insert("body".into(),json!("[REDACTED: size limit exceeded]"));
                if let Ok(mut data) = details.lock() { data.parameters = Some(Value::Object(params)); }
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            bytes.extend_from_slice(&chunk);
        }
        let parsed = if content.starts_with("application/json") {
            serde_json::from_slice::<Value>(&bytes).ok()
        } else { std::str::from_utf8(&bytes).ok().and_then(parse_form) };
        params.insert("body".into(), parsed.filter(Value::is_object).map(|v| sanitize(&v,route,0)).unwrap_or_else(|| json!("[REDACTED: invalid format or parse failed]")));
        req = Request::from_parts(parts,Body::from(Bytes::from(bytes)));
    } else if req.headers().get(header::CONTENT_LENGTH).is_some_and(|v| v.as_bytes() != b"0") {
        params.insert("body".into(),json!("[REDACTED: unparsed]"));
    }
    if !params.is_empty() { if let Ok(mut data) = details.lock() { data.parameters = Some(Value::Object(params)); } }
    Ok(req)
}
