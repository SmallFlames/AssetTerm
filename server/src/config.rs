use anyhow::{Context, Result, ensure};
use sqlx::mysql::{MySqlConnectOptions, MySqlSslMode};
use std::{env, net::SocketAddr};

pub const DEFAULT_DATABASE: &str = "asset_test";
pub fn is_test_database(name: &str) -> bool {
    name == DEFAULT_DATABASE
        || (name.starts_with("assetterm_test_")
            && name.len() > "assetterm_test_".len()
            && name.len() <= 64
            && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_'))
}
pub fn test_database_options() -> Result<MySqlConnectOptions> {
    let name = env::var("ASSETTERM_DB_NAME").unwrap_or_else(|_| DEFAULT_DATABASE.into());
    ensure!(
        is_test_database(&name),
        "Tests require asset_test or an assetterm_test_* schema"
    );
    database_options()
}

#[derive(Clone)]
pub struct Config {
    pub bind: SocketAddr,
    pub origin: String,
    pub secure_cookie: bool,
    pub session_secs: u64,
    pub max_terminal_sessions: usize,
    pub web_dir: String,
}
impl Config {
    pub fn from_env() -> Result<Self> {
        let origin = env::var("ASSETTERM_ORIGIN").unwrap_or("http://localhost:8080".into());
        let allow_insecure_http =
            parse_insecure_http(env::var("ASSETTERM_ALLOW_INSECURE_HTTP").ok().as_deref())?;
        let bind: SocketAddr = env::var("ASSETTERM_BIND")
            .unwrap_or("127.0.0.1:8080".into())
            .parse()?;
        let mut config = Self::new(
            bind,
            origin,
            allow_insecure_http,
            env::var("ASSETTERM_WEB_DIR").unwrap_or("../web/dist".into()),
        )?;
        if let Ok(value) = env::var("ASSETTERM_MAX_TERMINAL_SESSIONS") {
            config.max_terminal_sessions = value.parse().context("Invalid ASSETTERM_MAX_TERMINAL_SESSIONS")?;
            ensure!((1..=100_000).contains(&config.max_terminal_sessions), "ASSETTERM_MAX_TERMINAL_SESSIONS must be between 1 and 100000");
        }
        Ok(config)
    }

    /// The origin is the browser-facing origin, which can differ from the bind
    /// address/port behind a reverse proxy. Never derive it from request headers.
    pub fn new(
        bind: SocketAddr,
        origin: String,
        allow_insecure_http: bool,
        web_dir: String,
    ) -> Result<Self> {
        let secure_cookie = validate_origin(&origin, allow_insecure_http)?;
        ensure!(
            secure_cookie || bind.ip().is_loopback() || allow_insecure_http,
            "Plain HTTP must bind to loopback unless ASSETTERM_ALLOW_INSECURE_HTTP=yes"
        );
        Ok(Self {
            bind,
            origin,
            secure_cookie,
            session_secs: 8 * 3600,
            max_terminal_sessions: 5000,
            web_dir,
        })
    }
}
fn parse_insecure_http(value: Option<&str>) -> Result<bool> {
    match value {
        None | Some("no") => Ok(false),
        Some("yes") => Ok(true),
        _ => anyhow::bail!("ASSETTERM_ALLOW_INSECURE_HTTP must be yes or no"),
    }
}
fn validate_origin(origin: &str, allow_insecure_http: bool) -> Result<bool> {
    let uri: axum::http::Uri = origin.parse()?;
    ensure!(
        !origin.ends_with('/') && uri.path() == "/" && uri.query().is_none(),
        "Origin must contain scheme and authority only"
    );
    ensure!(
        uri.authority().is_some_and(|a| !a.as_str().contains('@')),
        "Origin must not contain credentials"
    );
    let authority = uri.authority().expect("authority checked above");
    ensure!(
        origin == format!("{}://{}", uri.scheme_str().unwrap_or_default(), authority),
        "Origin must contain only its exact scheme and authority"
    );
    let host = uri.host().unwrap_or_default();
    ensure!(
        !host.is_empty() && !host.contains('*'),
        "Origin requires an exact host"
    );
    let port_suffix = authority.as_str().strip_prefix(host).unwrap_or_default();
    ensure!(
        port_suffix.is_empty()
            || (port_suffix.starts_with(':') && uri.port_u16().is_some_and(|p| p > 0)),
        "Origin requires a valid port"
    );
    match uri.scheme_str() {
        Some("https") => Ok(true),
        Some("http")
            if allow_insecure_http
                || matches!(uri.host(), Some("localhost" | "127.0.0.1" | "[::1]")) =>
        {
            Ok(false)
        }
        _ => anyhow::bail!(
            "HTTPS required except on localhost unless ASSETTERM_ALLOW_INSECURE_HTTP=yes"
        ),
    }
}
pub fn database_options() -> Result<MySqlConnectOptions> {
    let password = zeroize::Zeroizing::new(
        env::var("ASSETTERM_DB_PASSWORD").context("ASSETTERM_DB_PASSWORD is required")?,
    );
    ensure!(
        !password.is_empty(),
        "ASSETTERM_DB_PASSWORD must not be empty"
    );
    let ssl = match env::var("ASSETTERM_DB_TLS")
        .as_deref()
        .unwrap_or("required")
    {
        "required" => MySqlSslMode::Required,
        "verify_identity" => MySqlSslMode::VerifyIdentity,
        "disabled" => MySqlSslMode::Disabled,
        _ => anyhow::bail!("ASSETTERM_DB_TLS must be required, verify_identity, or disabled"),
    };
    Ok(MySqlConnectOptions::new()
        .host(&env::var("ASSETTERM_DB_HOST").unwrap_or("127.0.0.1".into()))
        .port(
            env::var("ASSETTERM_DB_PORT")
                .unwrap_or("3306".into())
                .parse()?,
        )
        .username(&env::var("ASSETTERM_DB_USER").unwrap_or("assetterm".into()))
        .password(&password)
        .database(&env::var("ASSETTERM_DB_NAME").unwrap_or_else(|_| "assetterm".into()))
        .ssl_mode(ssl)
        .charset("utf8mb4"))
}
