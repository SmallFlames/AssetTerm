use assetterm_server::{StateData, config, db, logging, router};
use sqlx::{ConnectOptions, Connection, mysql::MySqlPoolOptions};
use std::time::Duration;
fn log_event(level: &str, event: &str, message: &str) {
    logging::event(level, event, message, None, None);
}
#[tokio::main]
async fn main() {
    std::panic::set_hook(Box::new(|info| {
        let location = info.location().map(|location| format!("{}:{}", location.file(), location.line())).unwrap_or_else(|| "unknown location".into());
        logging::event("ERROR", "process_panic", &format!("A thread panicked at {location}; see the failing operation for context."), None, None);
    }));
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).is_some_and(|arg| arg == "log-event") {
        if let (Some(level), Some(event), Some(message)) = (args.get(2), args.get(3), args.get(4)) {
            logging::event_for("container", level, event, message, None, None);
            return;
        }
        std::process::exit(2);
    }
    if args.get(1).is_some_and(|arg| arg == "log-stream") {
        let service = args.get(2).map(String::as_str).unwrap_or("container");
        if logging::stream(service).is_err() { std::process::exit(1); }
        return;
    }
    if let Err(error) = run().await {
        // Do not expose driver errors or connection options (may contain credentials).
        if let Some(message) = error.downcast_ref::<SchemaError>() {
            log_event("ERROR", "database_schema_failed", &message.0);
        } else if let Some(message) = error.downcast_ref::<StartupError>() {
            log_event("ERROR", "operation_failed", message.0);
        } else {
            log_event(
                "ERROR",
                "operation_failed",
                "Operation failed; verify environment, database connectivity, permissions and schema. Driver details are suppressed.",
            );
        }
        std::process::exit(1);
    }
}
#[derive(Debug)]
struct SchemaError(String);
impl std::fmt::Display for SchemaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str(&self.0) }
}
impl std::error::Error for SchemaError {}

fn schema_error(error: anyhow::Error) -> SchemaError {
    use sqlx::migrate::MigrateError;
    let detail = if let Some(migration) = error.downcast_ref::<MigrateError>() {
        match migration {
            MigrateError::ExecuteMigration(source, version) =>
                format!("Migration {version} failed: {}", safe_sql_error(source)),
            MigrateError::Execute(source) => safe_sql_error(source),
            other => other.to_string(),
        }
    } else if let Some(source) = error.downcast_ref::<sqlx::Error>() {
        safe_sql_error(source)
    } else {
        error.root_cause().to_string()
    };
    SchemaError(format!("{}: {detail}", error))
}
fn safe_sql_error(error: &sqlx::Error) -> String {
    match error {
        sqlx::Error::Database(database) => format!(
            "Database error (SQLSTATE {}, driver code {}); check permissions and schema",
            database.code().as_deref().unwrap_or("unknown"),
            database.try_downcast_ref::<sqlx::mysql::MySqlDatabaseError>()
                .map(|error| error.number().to_string()).unwrap_or_else(|| "unknown".into())
        ),
        sqlx::Error::Io(_) | sqlx::Error::PoolTimedOut => "Database connection unavailable".into(),
        _ => "Database operation failed; check connection, permissions and schema".into(),
    }
}
#[derive(Debug)]
struct StartupError(&'static str);
impl std::fmt::Display for StartupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for StartupError {}
async fn run() -> anyhow::Result<()> {
    let serve = std::env::args().nth(1).is_none_or(|arg| arg == "serve");
    loop {
        match run_once().await {
            Err(error) if serve && error.downcast_ref::<RetryServe>().is_some() => {
                let reason = error.downcast_ref::<RetryServe>().expect("checked above");
                log_event(
                    "WARN",
                    "database_retry",
                    &format!("{} Retrying in 5 seconds.", reason.0),
                );
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(5)) => {},
                    _ = shutdown_signal() => return Ok(()),
                }
            }
            result => return result,
        }
    }
}

#[derive(Debug)]
struct RetryServe(&'static str);
impl std::fmt::Display for RetryServe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for RetryServe {}

async fn run_once() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().is_some_and(|a| a == "--help") {
        println!(
            "assetterm-server [serve|inspect-db|migrate|init-admin|rotate-credentials|trust-host HOST PORT SHA256:FINGERPRINT CONFIRMED_BY]\nSee server/README.md. Database password is read only from ASSETTERM_DB_PASSWORD."
        );
        return Ok(());
    }
    let options = config::database_options()
        .map_err(|_| {
            StartupError("Invalid database environment; ASSETTERM_DB_PASSWORD is required.")
        })?
        .disable_statement_logging();
    if args.first().is_some_and(|a| a == "inspect-db") {
        // Pools retry transient handshakes, hiding the original cause behind a timeout.
        // A one-shot diagnostic keeps the cause useful without exposing driver text.
        let probe = tokio::time::timeout(
            Duration::from_secs(10),
            sqlx::MySqlConnection::connect_with(&options),
        )
        .await
        .map_err(|_| StartupError("Database handshake timed out."))?
        .map_err(database_startup_error)?;
        probe.close().await.map_err(database_startup_error)?;
    }
    let pool = MySqlPoolOptions::new()
        .max_connections(10)
        .acquire_timeout(Duration::from_secs(5))
        .after_connect(|conn, _| {
            Box::pin(async move {
                sqlx::query("SET time_zone = '+00:00'")
                    .execute(conn)
                    .await?;
                Ok(())
            })
        })
        .connect_with(options)
        .await
        .map_err(|error| {
            if args.first().is_none_or(|arg| arg == "serve")
                && matches!(error, sqlx::Error::Io(_) | sqlx::Error::PoolTimedOut)
            {
                anyhow::Error::new(RetryServe("Database connection unavailable."))
            } else {
                anyhow::Error::new(database_startup_error(error))
            }
        })?;
    match args.first().map(String::as_str).unwrap_or("serve") {
        "inspect-db" => db::inspect(&pool).await?,
        "migrate" => db::migrate(&pool).await.map_err(schema_error)?,
        "init-admin" => db::init_admin(&pool).await?,
        "trust-host" => db::trust_host(&pool, &args[1..]).await?,
        "rotate-credentials" => {
            let ring = assetterm_server::credentials::Keyring::from_env()?
                .ok_or(StartupError("Credential key configuration is required."))?;
            let count = assetterm_server::credentials::rotate(&pool, &ring)
                .await
                .map_err(|e| StartupError(e.code))?;
            log_event("INFO", "credentials_rotated", &format!("Rotated {count} credential records; retain old keys for backup recovery."));
        }
        "serve" => {
            let config = config::Config::from_env().map_err(|_| {
                StartupError(
                    "Invalid server configuration; check ASSETTERM_ORIGIN, ASSETTERM_BIND and ASSETTERM_ALLOW_INSECURE_HTTP (yes/no).",
                )
            })?;
            let configured_instance = std::env::var("ASSETTERM_INSTANCE_ID");
            let recover_owned = std::env::var("ASSETTERM_RECOVER_OWNED").as_deref() == Ok("yes");
            if recover_owned && configured_instance.is_err() {
                return Err(StartupError("Recovery requires a stable ASSETTERM_INSTANCE_ID and confirmation that its prior process has stopped.").into());
            }
            let instance_is_ephemeral = configured_instance.is_err();
            let instance_id = match configured_instance {
                Ok(value) => uuid::Uuid::parse_str(&value).map_err(|_| {
                    StartupError(
                        "ASSETTERM_INSTANCE_ID must be a UUID unique to this installation.",
                    )
                })?,
                Err(std::env::VarError::NotPresent) => uuid::Uuid::new_v4(),
                Err(_) => return Err(StartupError("Invalid ASSETTERM_INSTANCE_ID.").into()),
            };
            // Session resources are process-local: only one serving instance may own this database.
            let mut lock = pool.acquire().await?;
            // An interrupted network can leave the old TCP connection alive on MySQL.
            // Bound its idle lifetime so its advisory lock eventually releases itself.
            // The lock monitor below refreshes this connection every 30 seconds.
            sqlx::query("SET SESSION wait_timeout = 90")
                .execute(&mut *lock)
                .await?;
            let lock_name: String =
                sqlx::query_scalar("SELECT CONCAT(DATABASE(), ':assetterm-server')")
                    .fetch_one(&mut *lock)
                    .await?;
            let acquired: Option<i64> = sqlx::query_scalar("SELECT GET_LOCK(?,0)")
                .bind(&lock_name)
                .fetch_one(&mut *lock)
                .await?;
            if acquired != Some(1) {
                return Err(RetryServe("Database ownership lock is held by another connection; check for another server or a stale database connection.").into());
            }
            if instance_is_ephemeral {
                log_event("WARN", "instance_id_ephemeral", "ASSETTERM_INSTANCE_ID is unset; crash recovery across restarts is disabled.");
            }
            log_event("INFO", "schema_check_started", "Checking database migration history and schema.");
            db::migrate_owned(&mut lock).await.map_err(schema_error)?;
            if std::env::var_os("ASSETTERM_ADMIN_USERNAME").is_some()
                || std::env::var_os("ASSETTERM_ADMIN_PASSWORD").is_some()
            {
                let users: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM at_users")
                    .fetch_one(&mut *lock).await.map_err(|_| StartupError("Cannot check administrator initialization."))?;
                if users == 0 {
                    db::init_admin(&pool).await.map_err(|_| StartupError("Cannot initialize administrator; check ASSETTERM_ADMIN_USERNAME and ASSETTERM_ADMIN_PASSWORD (12 to 1024 bytes)."))?;
                }
            }
            if recover_owned {
                db::recover_owned_connections(&mut lock, &lock_name, instance_id).await?;
            }
            let (lock_failed_tx, lock_failed_rx) = tokio::sync::oneshot::channel();
            let lock_monitor = tokio::spawn(async move {
                let mut ticker = tokio::time::interval(Duration::from_secs(30));
                loop {
                    ticker.tick().await;
                    let still_held=tokio::time::timeout(Duration::from_secs(5),sqlx::query_scalar::<_,Option<i64>>("SELECT IS_USED_LOCK(CONCAT(DATABASE(), ':assetterm-server')) = CONNECTION_ID()").fetch_one(&mut *lock)).await;
                    if !matches!(still_held, Ok(Ok(Some(1)))) {
                        let _ = lock_failed_tx.send(());
                        break;
                    }
                }
            });
            let listener = tokio::net::TcpListener::bind(config.bind).await?;
            let state = StateData::with_instance(config, pool, instance_id)?;
            let cleanup_state = state.clone();
            let login_cleanup = tokio::spawn(async move {
                let mut ticker = tokio::time::interval(Duration::from_secs(60));
                loop {
                    ticker.tick().await;
                    let removed = cleanup_state.prune_expired_logins().await;
                    if removed > 0 {
                        log_event("INFO", "expired_logins_pruned", &format!("Removed {removed} expired login sessions."));
                    }
                }
            });
            log_event(
                "INFO",
                "server_listening",
                &format!("AssetTerm listening on {}", listener.local_addr()?),
            );
            let stop_state = state.clone();
            let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
            axum::serve(listener, router(state).into_make_service_with_connect_info::<std::net::SocketAddr>())
                .with_graceful_shutdown(async move {
                    let lost = tokio::select! {_=shutdown_signal()=>false,_ = lock_failed_rx=>true};
                    for session in stop_state.terminals.lock().await.values() {
                        session.cancel.cancel();
                    }
                    let _ = shutdown_tx.send(lost);
                })
                .await?;
            lock_monitor.abort();
            login_cleanup.abort();
            if shutdown_rx.await.unwrap_or(false) {
                log_event(
                    "WARN",
                    "database_lock_lost",
                    "Database ownership lock lost; sessions closed and server will reconnect.",
                );
                return Err(RetryServe("Database ownership lock was lost.").into());
            }
            log_event(
                "INFO",
                "server_stopped",
                "Server stopped after shutdown signal.",
            );
        }
        _ => return Err(StartupError("Unknown command; use --help").into()),
    }
    Ok(())
}
fn database_startup_error(error: sqlx::Error) -> StartupError {
    // Classify failures without rendering driver strings or connection options.
    StartupError(match error {
        sqlx::Error::Tls(_) => {
            "Database TLS handshake failed; verify server TLS support and certificate configuration."
        }
        sqlx::Error::Io(_) => {
            "Database network connection failed; verify host, port and reachability."
        }
        sqlx::Error::PoolTimedOut => "Database connection timed out.",
        sqlx::Error::Database(ref db) => match db.code().as_deref() {
            Some("28000") => {
                "Database authentication failed; verify the injected account and password."
            }
            Some("42000") => {
                "Database access denied or database unavailable; verify schema and account grants."
            }
            _ => {
                "Database rejected the connection; verify schema, permissions and server configuration."
            }
        },
        _ => "Database connection failed; driver details are intentionally suppressed.",
    })
}
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        if let Ok(mut signal) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            tokio::select! {_=tokio::signal::ctrl_c()=>{},_=signal.recv()=>{}}
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}
