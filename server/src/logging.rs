use chrono::{DateTime, SecondsFormat, Utc};
use serde::Serialize;
use std::io::{self, BufRead, Write};
use std::time::Instant;
use std::sync::{Arc, Mutex};
use axum::{extract::{ConnectInfo, MatchedPath, Request, State}, middleware::Next, response::Response, http::{header, HeaderValue}};
use crate::{AppState, auth};

#[derive(Clone, Copy)]
pub struct ErrorCode(pub &'static str);

#[derive(Clone)]
pub struct RequestId(pub String);

#[derive(Clone)]
pub struct RequestUser(pub String);

#[derive(Clone)]
pub struct RequestResource(pub &'static str, pub String, pub Option<String>);

#[derive(Serialize)]
struct RequestRecord<'a> {
    timestamp: String,
    level: &'a str,
    service: &'static str,
    event: &'a str,
    message: &'a str,
    operation: &'a str,
    outcome: &'a str,
    request_id: &'a str,
    method: &'a str,
    route: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    resource_type: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    resource_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    resource_name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    user_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    username: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    peer_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    duration_ms: Option<u128>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_code: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_reason: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    parameters: Option<serde_json::Value>,
    database_effect: &'a str,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    database_changes: Vec<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    database_error: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<serde_json::Value>,
}

struct RequestLog {
    id: String,
    method: String,
    route: String,
    resource: Option<(&'static str, String)>,
    resource_name: Option<String>,
    user_id: Option<String>,
    username: Option<String>,
    peer_ip: Option<String>,
    details: crate::business_log::Shared,
    started: Instant,
    completed: bool,
}

impl RequestLog {
    fn write(&self, level: &str, event: &str, status: Option<u16>, error_code: Option<&str>) {
        let details = self.details.lock().map(|v| v.clone()).unwrap_or_default();
        let operation = details.operation.unwrap_or_else(|| crate::business_log::operation(&self.method, &self.route));
        let outcome = if event == "http_request_started" { "Started" }
            else if event == "http_request_interrupted" { "Interrupted" }
            else if error_code == Some("TOTP_REQUIRED") { "Two-factor authentication required" }
            else if let Some(value) = details.outcome { value }
            else if status.is_some_and(|v| v >= 400) { "Failed" }
            else if status == Some(101) { "Channel established; see channel logs for result" }
            else { "Succeeded" };
        let message = format!("{operation}: {outcome}");
        let database_effect = if event == "http_request_started" { "Request in progress" }
            else if details.database_changes.is_empty() { "No committed database changes recorded for this request" }
            else { "Committed changes are listed in database_changes" };
        let record = RequestRecord {
            timestamp: Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
            level, service: "assetterm", event, message: &message, operation, outcome,
            request_id: &self.id, method: &self.method, route: &self.route,
            resource_type: self.resource.as_ref().map(|(kind, _)| *kind),
            resource_id: self.resource.as_ref().map(|(_, id)| id.as_str()),
            resource_name: self.resource_name.as_deref(),
            user_id: self.user_id.as_deref(), username:self.username.as_deref(), peer_ip: self.peer_ip.clone(), status,
            duration_ms: (event != "http_request_started").then(|| self.started.elapsed().as_millis()), error_code,
            error_reason: error_code.map(crate::business_log::reason),
            parameters: details.parameters, database_effect, database_changes: details.database_changes, database_error: details.database_error, result:details.result,
        };
        eprintln!("{}", serde_json::to_string(&record).expect("request log is serializable"));
    }
}

impl Drop for RequestLog {
    fn drop(&mut self) {
        if !self.completed {
            self.write("WARN", "http_request_interrupted", None, Some("REQUEST_INTERRUPTED"));
        }
    }
}

pub async fn request(State(state): State<AppState>, mut req: Request, next: Next) -> Response {
    let started = Instant::now();
    let method = match req.method().as_str() {
        "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS" => req.method().to_string(),
        _ => "OTHER".to_string(),
    };
    // Unknown paths may contain credentials or user data. Never log raw URLs.
    let route = req.extensions().get::<MatchedPath>()
        .map(|route| route.as_str().to_owned())
        .unwrap_or_else(|| "[static-or-unmatched]".to_owned());
    let resource_type = match route.as_str() {
        "/api/assets/{id}" => Some("asset"),
        "/api/groups/{id}" => Some("asset_group"),
        "/api/sessions/{id}" | "/api/sessions/{id}/directory" |
        "/api/sessions/{id}/download-check" | "/api/sessions/{id}/download" |
        "/ws/sessions/{id}" | "/ws/sessions/{id}/upload" | "/ws/sessions/{id}/download" => Some("ssh_session"),
        "/api/account/sessions/{id}" => Some("login_session"),
        _ => None,
    };
    let mut resource = resource_type.and_then(|kind| {
        req.uri().path().split('/').nth(if kind == "login_session" { 4 } else { 3 })
            .and_then(|id| uuid::Uuid::parse_str(id).ok())
            .map(|id| (kind, id.to_string()))
    });
    if route == "/api/activity/{id}" {
        if let Some(id) = req.uri().path().split('/').nth(3) {
            let id = id.replace("%3A", ":").replace("%3a", ":");
            if crate::user_data::valid_activity_id(&id) {
                resource = Some(("activity", id));
            }
        }
    }
    let peer_ip = req.extensions().get::<ConnectInfo<std::net::SocketAddr>>()
        .map(|peer| peer.0.ip().to_string());
    let mut log = RequestLog {
        id: uuid::Uuid::new_v4().to_string(), method, route, resource, resource_name: None, user_id: None, username:None, peer_ip,
        details: Arc::new(Mutex::new(crate::business_log::Details::default())),
        started, completed: false,
    };
    log.write("INFO", "http_request_started", None, None);
    let user = if let Some(token) = auth::cookie_token(req.headers()) {
        let hash = auth::token_hash(token);
        state.logins.lock().await.get(&hash)
            .filter(|session| session.expires > Instant::now())
            .map(|session| (session.user_id.clone(),session.username.clone()))
    } else { None };
    if let Some((id,name)) = user { log.user_id=Some(id); log.username=Some(name); }
    req.extensions_mut().insert(RequestId(log.id.clone()));
    let captured = crate::business_log::capture(req, &log.route, &log.details).await;
    let mut response = match captured {
        Ok(req) => crate::business_log::REQUEST.scope(log.details.clone(), next.run(req)).await,
        Err(status) => {
            use axum::response::IntoResponse;
            let mut response = (status,axum::Json(serde_json::json!({"error":{"code":"INVALID_REQUEST","message":"INVALID_REQUEST"}}))).into_response();
            response.extensions_mut().insert(ErrorCode("INVALID_REQUEST"));
            response.headers_mut().insert(header::CACHE_CONTROL,HeaderValue::from_static("no-store"));
            response.headers_mut().insert(header::X_CONTENT_TYPE_OPTIONS,HeaderValue::from_static("nosniff"));
            response.headers_mut().insert(header::X_FRAME_OPTIONS,HeaderValue::from_static("DENY"));
            response
        }
    };
    if let Some(user) = response.extensions().get::<RequestUser>() {
        log.user_id = Some(user.0.clone());
    }
    if let Some(resource) = response.extensions().get::<RequestResource>() {
        log.resource = Some((resource.0, resource.1.clone()));
        log.resource_name = resource.2.clone();
    }
    if log.username.is_none() && log.route == "/api/auth/login" {
        if let Ok(details) = log.details.lock() {
            log.username = details.parameters.as_ref().and_then(|p| p.get("body")).and_then(|b| b.get("username")).and_then(|v| v.as_str()).map(str::to_owned);
        }
    }
    let status = response.status().as_u16();
    let error = response.extensions().get::<ErrorCode>().map(|code| code.0);
    let business_failed = log.details.lock().ok().and_then(|d| d.outcome).is_some_and(|v| v == "Failed" || v == "Preflight failed");
    let level = if status >= 500 { "ERROR" } else if status >= 400 || business_failed { "WARN" } else { "INFO" };
    log.write(level, "http_request_completed", Some(status), error);
    response.headers_mut().insert("x-request-id", HeaderValue::from_str(&log.id).expect("UUID header"));
    log.completed = true;
    response
}

pub fn websocket(request_id: &RequestId, event: &'static str, message: &'static str, reason: Option<&str>, duration_ms: Option<u128>, bytes: Option<u64>) {
    #[derive(Serialize)]
    struct WebSocketRecord<'a> {
        timestamp: String,
        level: &'static str,
        service: &'static str,
        event: &'static str,
        message: &'static str,
        detail: &'static str,
        request_id: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        duration_ms: Option<u128>,
        #[serde(skip_serializing_if = "Option::is_none")]
        bytes: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        reason_description: Option<&'a str>,
    }
    let description = match event {
        "terminal_started" => "Terminal channel established",
        "terminal_finished" => if reason.is_some() { "Terminal channel interrupted" } else { "Terminal channel closed" },
        "terminal_upgrade_failed" => "Terminal channel setup failed",
        "upload_started" => "Upload channel established",
        "upload_finished" => if reason == Some("CANCELLED") { "Upload cancelled" } else if reason.is_some() { "Upload failed" } else { "Upload completed" },
        "upload_upgrade_failed" => "Upload channel setup failed",
        "download_started" => "Download channel established",
        "download_finished" => if reason == Some("CANCELLED") { "Download cancelled" } else if reason.is_some() { "Download failed" } else { "Server sent download data" },
        "download_upgrade_failed" => "Download channel setup failed",
        "native_download_started" => "Browser download stream established",
        "native_download_finished" => if reason.is_some() { "Browser download stream failed" } else { "Server sent browser download data" },
        "native_download_interrupted" => "Browser download stream interrupted",
        _ => "Terminal or transfer channel state changed",
    };
    let record = WebSocketRecord {
        timestamp: Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
        level: if reason.is_some() && reason != Some("CANCELLED") { "WARN" } else { "INFO" },
        service: "assetterm", event, message:description, detail:message,
        request_id: &request_id.0, duration_ms, bytes, reason,
        reason_description:reason.map(crate::business_log::reason),
    };
    eprintln!("{}", serde_json::to_string(&record).expect("websocket log is serializable"));
}

pub fn transfer_parameters(request_id:&RequestId, session:&crate::terminal::LiveSession, upload:bool, value:&serde_json::Value) {
    #[derive(Serialize)]
    struct TransferRecord<'a> {
        timestamp:String, level:&'static str, service:&'static str, event:&'static str, message:&'static str,
        request_id:&'a str, user_id:&'a str, session_id:&'a str, asset_id:&'a str, asset_name:&'a str,
        parameters:serde_json::Value,
    }
    let record = TransferRecord {
        timestamp:Utc::now().to_rfc3339_opts(SecondsFormat::Millis,true), level:"INFO", service:"assetterm",
        event:if upload {"upload_parameters"} else {"download_parameters"},
        message:if upload {"Received upload parameters"} else {"Received download parameters"},
        request_id:&request_id.0, user_id:&session.user_id, session_id:&session.id,
        asset_id:&session.asset.id, asset_name:&session.asset.name,
        parameters:crate::business_log::sanitize_transfer(value,if upload {"/ws/sessions/{id}/upload"} else {"/ws/sessions/{id}/download"}),
    };
    eprintln!("{}",serde_json::to_string(&record).expect("transfer log is serializable"));
}

pub fn background_database(session:&crate::terminal::LiveSession, event:&'static str, action:&'static str, result:Result<u64,&'static str>) {
    #[derive(Serialize)]
    struct Background<'a> {
        timestamp:String,level:&'static str,service:&'static str,event:&'static str,message:String,
        user_id:&'a str,asset_id:&'a str,session_id:&'a str,database_changes:Vec<serde_json::Value>,
        #[serde(skip_serializing_if="Option::is_none")] reason:Option<&'static str>,
    }
    let (level,message,changes,reason) = match result {
        Ok(count) => ("INFO",format!("{action}: Succeeded"),vec![serde_json::json!({"table":"at_connections","action":action,"affected_rows":count,"details":{"session_id":session.id}})],None),
        Err(reason) => ("WARN",format!("{action}: Failed"),vec![],Some(reason)),
    };
    let record = Background { timestamp:Utc::now().to_rfc3339_opts(SecondsFormat::Millis,true),level,service:"assetterm",event,message,
        user_id:&session.user_id,asset_id:&session.asset.id,session_id:&session.id,database_changes:changes,reason };
    eprintln!("{}",serde_json::to_string(&record).expect("background log is serializable"));
}

#[derive(Serialize)]
struct Record<'a> {
    timestamp: &'a str,
    level: &'a str,
    service: &'a str,
    event: &'a str,
    message: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    session_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'a str>,
}

fn format_record(record: &Record<'_>) -> String {
    serde_json::to_string(record).expect("log record is serializable")
}
fn event_description(event:&str) -> Option<&'static str> {
    Some(match event {
        "schema_check_started" => "Checking database schema and migration history",
        "schema_ready" => "Database schema check completed",
        "migration_pending" => "Pending database migration found",
        "database_schema_failed" => "Database migration or schema check failed",
        "database_starting" => "Waiting for embedded database",
        "database_start_failed" => "Embedded database failed to start",
        "database_start_timeout" => "Embedded database startup timed out",
        "database_retry" => "Database unavailable; preparing to retry",
        "database_lock_lost" => "Database ownership lock lost; releasing sessions and reconnecting",
        "configuration_invalid" => "Invalid service configuration",
        "secret_missing" | "credential_key_missing" => "Persistent key missing",
        "server_listening" => "Backend server listening",
        "server_stopped" => "Backend server stopped",
        "service_exited" => "Container service exited",
        "startup_command_failed" => "Container startup command failed",
        "startup_admin" => "Administrator initialization",
        "startup_existing_users" => "Starting with existing database accounts",
        "admin_created" => "Administrator account created",
        "trusted_host_added" => "Host identity record added",
        "expired_logins_pruned" => "Expired login sessions cleaned up",
        "instance_id_ephemeral" => "Instance identifier is ephemeral",
        "credentials_rotated" => "Credential key rotation completed",
        "account_security_changed" => "Account security settings updated",
        "terminal_disconnected" => "Terminal connection interrupted",
        "upload_stopped" => "Upload stopped",
        "process_panic" => "Backend thread panicked",
        "operation_failed" => "Backend operation failed",
        _ => return None,
    })
}

pub fn event(
    level: &str,
    event: &str,
    message: &str,
    session_id: Option<&str>,
    reason: Option<&str>,
) {
    event_for("assetterm", level, event, message, session_id, reason);
}

pub fn event_for(
    service: &str,
    level: &str,
    event: &str,
    message: &str,
    session_id: Option<&str>,
    reason: Option<&str>,
) {
    let timestamp = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
    let caption = event_description(event);
    let record = Record {
        timestamp: &timestamp,
        level,
        service,
        event,
        message: caption.unwrap_or(message),
        detail: caption.map(|_| message),
        session_id,
        reason,
    };
    eprintln!("{}", format_record(&record));
}

/// Wraps external process output while preserving the original line and severity.
pub fn stream(service: &str) -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    stream_lines(service, stdin.lock(), stdout.lock())
}

fn stream_lines(service: &str, input: impl BufRead, mut output: impl Write) -> io::Result<()> {
    for line in input.lines() {
        let line = line?;
        if line.is_empty() {
            continue;
        }
        if service != "mysql" && let Ok(value) = serde_json::from_str::<serde_json::Value>(&line) {
            if line.starts_with("{\"timestamp\":")
                && value.get("timestamp").and_then(|v| v.as_str()).is_some()
                && value.get("level").and_then(|v| v.as_str()).is_some()
                && value.get("service").and_then(|v| v.as_str()).is_some()
                && value.get("event").and_then(|v| v.as_str()).is_some()
            {
                writeln!(output, "{line}")?;
                output.flush()?;
                continue;
            }
        }
        let first = line.split_whitespace().next().unwrap_or("");
        let timestamp = DateTime::parse_from_rfc3339(first)
            .map(|time| {
                time.with_timezone(&Utc)
                    .to_rfc3339_opts(SecondsFormat::Millis, true)
            })
            .unwrap_or_else(|_| Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true));
        let level =
            if line.contains("[ERROR]") || line.contains("[Error]") || line.starts_with("ERROR ") {
                "ERROR"
            } else if line.contains("[Warning]") || line.contains("[WARN]") {
                "WARN"
            } else {
                "INFO"
            };
        let lower = line.to_ascii_lowercase();
        let secret = ["password","passphrase","private_key","secret","token","ciphertext"].iter().any(|word| lower.contains(word));
        let caption = if secret {
            "Process output contains sensitive fields and was redacted"
        } else if service == "mysql" && line.contains("[MY-010931]") {
            "MySQL is ready"
        } else if service == "mysql" && line.contains("[MY-010116]") {
            "MySQL is starting"
        } else if service == "mysql" && line.contains("[MY-010910]") {
            "MySQL stopped"
        } else if service == "mysql" && level == "ERROR" {
            "MySQL reported an error"
        } else if service == "mysql" && level == "WARN" {
            "MySQL reported a warning"
        } else if service == "mysql" {
            "MySQL process output"
        } else {
            "Container process output"
        };
        let record = Record {
            timestamp: &timestamp,
            level,
            service,
            event: "process_output",
            message: caption,
            detail: Some(if secret { "[REDACTED]" } else { &line }),
            session_id: None,
            reason: None,
        };
        writeln!(output, "{}", format_record(&record))?;
        output.flush()?;
    }
    Ok(())
}
