use anyhow::{Context, Result, ensure};
use sqlx::{MySqlConnection, MySqlPool, Row};
pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../migrations");

/// Recover only records owned by this installation, on the connection holding
/// the database-wide server lock. Unowned legacy records are deliberately left alone.
pub async fn recover_owned_connections(
    lock: &mut sqlx::MySqlConnection,
    lock_name: &str,
    instance_id: uuid::Uuid,
) -> Result<u64> {
    let held: Option<i64> = sqlx::query_scalar("SELECT IS_USED_LOCK(?) = CONNECTION_ID()")
        .bind(lock_name)
        .fetch_one(&mut *lock)
        .await?;
    ensure!(held == Some(1), "Server ownership lock is not held");
    let changed = sqlx::query("UPDATE at_connections c JOIN at_connection_owners o ON o.connection_id=c.id SET c.state='closed',c.error_code='SERVER_RESTART',c.ended_at=UTC_TIMESTAMP(6) WHERE o.instance_id=? AND c.ended_at IS NULL")
        .bind(instance_id.to_string())
        .execute(&mut *lock)
        .await?;
    Ok(changed.rows_affected())
}

pub async fn inspect(pool: &MySqlPool) -> Result<()> {
    let row=sqlx::query("SELECT DATABASE() db, VERSION() version, CURRENT_USER() account, @@character_set_database charset").fetch_one(pool).await?;
    println!(
        "database={} version={} account={} charset={}",
        row.get::<String, _>("db"),
        row.get::<String, _>("version"),
        row.get::<String, _>("account"),
        row.get::<String, _>("charset")
    );
    for row in sqlx::query("SHOW GRANTS FOR CURRENT_USER()")
        .fetch_all(pool)
        .await?
    {
        println!("grant: {}", row.get::<String, _>(0));
    }
    let tables = table_names(pool).await?;
    println!("existing tables: {}", tables.join(", "));
    if tables.iter().any(|s| s == "_sqlx_migrations") {
        for row in sqlx::query(
            "SELECT version, description, success FROM _sqlx_migrations ORDER BY version",
        )
        .fetch_all(pool)
        .await?
        {
            println!(
                "migration={} description={} success={}",
                row.get::<i64, _>("version"),
                row.get::<String, _>("description"),
                row.get::<bool, _>("success")
            );
        }
    }
    Ok(())
}
async fn table_names(pool: &MySqlPool) -> Result<Vec<String>> {
    // MySQL 8 marks information_schema identifiers with BINARY_FLAG even when
    // their charset is textual. SQLx then rejects String as VARBINARY. Explicitly
    // convert the metadata to a nonbinary character type before decoding.
    Ok(sqlx::query_scalar("SELECT CAST(TABLE_NAME AS CHAR CHARACTER SET utf8mb4) FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() ORDER BY TABLE_NAME").fetch_all(pool).await?)
}
pub async fn migrate(pool: &MySqlPool) -> Result<()> {
    let mut connection = pool.acquire().await.context("Acquire migration connection")?;
    let lock_name: String = sqlx::query_scalar("SELECT CONCAT(DATABASE(), ':assetterm-server')")
        .fetch_one(&mut *connection).await.context("Determine database ownership lock")?;
    let acquired: Option<i64> = sqlx::query_scalar("SELECT GET_LOCK(?, 0)")
        .bind(&lock_name).fetch_one(&mut *connection).await.context("Acquire database ownership lock")?;
    ensure!(acquired == Some(1), "Database is owned by another AssetTerm server");
    let result = migrate_owned(&mut connection).await;
    let release = sqlx::query("SELECT RELEASE_LOCK(?)").bind(&lock_name)
        .execute(&mut *connection).await;
    result?;
    release.context("Release database ownership lock")?;
    Ok(())
}

/// The caller must hold the server ownership lock on this connection.
pub async fn migrate_owned(connection: &mut MySqlConnection) -> Result<()> {
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT CAST(TABLE_NAME AS CHAR CHARACTER SET utf8mb4) FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() ORDER BY TABLE_NAME"
    ).fetch_all(&mut *connection).await.context("Read database table inventory")?;
    let history: Vec<(i64, Vec<u8>, bool)> = if tables.iter().any(|s| s == "_sqlx_migrations") {
        sqlx::query_as("SELECT version, checksum, success FROM _sqlx_migrations")
            .fetch_all(&mut *connection).await.context("Read migration history")?
    } else {
        Vec::new()
    };
    validate_migration_state(&tables, &history)?;
    if !history.iter().any(|(version, _, _)| *version == 3)
        && tables.iter().any(|table| table == "at_host_keys")
    {
        let incompatible: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM at_host_keys WHERE CHAR_LENGTH(confirmed_by)>36",
        ).fetch_one(&mut *connection).await.context("Check legacy host key attribution")?;
        ensure!(incompatible == 0,
            "Migration 3 cannot preserve {incompatible} legacy host key attribution values longer than 36 characters");
    }
    for migration in MIGRATOR.iter().filter(|migration| !history.iter().any(|(version, _, _)| *version == migration.version)) {
        schema_log("INFO", "migration_pending", &format!("Migration {} ({}) will be applied", migration.version, migration.description));
    }
    MIGRATOR.run_direct(&mut *connection).await.context("Apply database migrations")?;
    for (table, query) in [
        ("at_users", "SELECT id, username, password_hash, enabled, created_at, preferences, totp_secret, totp_last_step FROM at_users LIMIT 0"),
        ("at_assets", "SELECT id, owner_id, name, host, port, username, auth_type, tags, created_at, updated_at, revision, has_credentials FROM at_assets LIMIT 0"),
        ("at_connections", "SELECT id, user_id, asset_id, started_at, ended_at, state, error_code FROM at_connections LIMIT 0"),
        ("at_host_keys", "SELECT host, port, fingerprint, confirmed_by, confirmed_at FROM at_host_keys LIMIT 0"),
        ("at_connection_owners", "SELECT connection_id, instance_id FROM at_connection_owners LIMIT 0"),
        ("at_asset_credentials", "SELECT asset_id, key_id, nonce, ciphertext FROM at_asset_credentials LIMIT 0"),
        ("at_security_audit", "SELECT id, actor_id, asset_id, event, occurred_at FROM at_security_audit LIMIT 0"),
        ("at_asset_host_keys", "SELECT asset_id, fingerprint, confirmed_by, confirmed_at FROM at_asset_host_keys LIMIT 0"),
        ("at_asset_groups", "SELECT id, owner_id, name, deleted, created_at FROM at_asset_groups LIMIT 0"),
        ("at_user_workspace", "SELECT user_id, revision, favorites, recent FROM at_user_workspace LIMIT 0"),
        ("at_user_activity", "SELECT user_id, id, occurred_at, record FROM at_user_activity LIMIT 0"),
    ] {
        sqlx::query(query).execute(&mut *connection).await
            .with_context(|| format!("Verify required columns in {table}"))?;
    }
    let columns: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT CAST(TABLE_NAME AS CHAR CHARACTER SET utf8mb4), CAST(COLUMN_NAME AS CHAR CHARACTER SET utf8mb4), CAST(DATA_TYPE AS CHAR CHARACTER SET utf8mb4) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND LEFT(TABLE_NAME, 3) = 'at_'"
    ).fetch_all(&mut *connection).await.context("Read column types for schema verification")?;
    let expected = [
        ("at_users", "id:char username:varchar password_hash:varchar enabled:tinyint created_at:datetime preferences:json totp_secret:json totp_last_step:bigint"),
        ("at_assets", "id:char owner_id:char name:varchar host:varchar port:smallint username:varchar auth_type:varchar tags:json created_at:datetime updated_at:datetime revision:bigint has_credentials:tinyint"),
        ("at_connections", "id:char user_id:char asset_id:char started_at:datetime ended_at:datetime state:varchar error_code:varchar"),
        ("at_host_keys", "host:varchar port:smallint fingerprint:varchar confirmed_by:varchar confirmed_at:datetime"),
        ("at_connection_owners", "connection_id:char instance_id:char"),
        ("at_asset_credentials", "asset_id:char key_id:varchar nonce:binary ciphertext:mediumblob"),
        ("at_security_audit", "id:bigint actor_id:char asset_id:char event:varchar occurred_at:datetime"),
        ("at_asset_host_keys", "asset_id:char fingerprint:varchar confirmed_by:char confirmed_at:datetime"),
        ("at_asset_groups", "id:char owner_id:char name:varchar deleted:tinyint created_at:datetime"),
        ("at_user_workspace", "user_id:char revision:bigint favorites:json recent:json"),
        ("at_user_activity", "user_id:char id:varchar occurred_at:bigint record:json"),
    ];
    for (table, definitions) in expected {
        for definition in definitions.split_whitespace() {
            let (column, expected_type) = definition.split_once(':').expect("static column definition");
            let actual = columns.iter().find(|(t, c, _)| t == table && c == column)
                .map(|(_, _, kind)| kind.as_str()).unwrap_or("missing");
            ensure!(actual == expected_type, "Schema mismatch for {table}.{column}: expected {expected_type}, found {actual}");
        }
    }
    schema_log("INFO", "schema_ready", &format!("Database schema verified at migration {}", MIGRATOR.iter().map(|migration| migration.version).max().unwrap_or(0)));
    Ok(())
}

fn schema_log(level: &str, event: &str, message: &str) {
    crate::logging::event(level, event, message, None, None);
}

fn validate_migration_state(tables: &[String], history: &[(i64, Vec<u8>, bool)]) -> Result<()> {
    let mut applied_initial = false;
    for (version, checksum, success) in history {
        ensure!(*success, "Migration {version} is incomplete; inspect the database before retrying");
        let migration = MIGRATOR.iter().find(|m| m.version == *version)
            .ok_or_else(|| anyhow::anyhow!("Migration {version} is not recognized by this application version"))?;
        ensure!(migration.checksum.as_ref() == checksum, "Migration {version} checksum does not match this application version");
        applied_initial |= *version == 1;
    }
    if !applied_initial {
        ensure!(
            !tables.iter().any(|s| s.starts_with("at_")),
            "Existing at_ tables without the matching applied migration; refusing to adopt them"
        );
    }
    Ok(())
}

pub async fn init_admin(pool: &MySqlPool) -> Result<()> {
    let name = std::env::var("ASSETTERM_ADMIN_USERNAME")?;
    let password = zeroize::Zeroizing::new(std::env::var("ASSETTERM_ADMIN_PASSWORD")?);
    ensure!(
        !name.is_empty() && name.len() <= 64 && password.len() >= 12 && password.len() <= 1024,
        "Username must be 1..64 bytes and password 12..1024 bytes"
    );
    let hash = crate::auth::hash_password(&password)?;
    // INSERT deliberately refuses an existing username; never resets passwords.
    sqlx::query("INSERT INTO at_users (id,username,password_hash) VALUES (?,?,?)")
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(name)
        .bind(hash)
        .execute(pool)
        .await?;
    crate::logging::event("INFO", "admin_created", "Administrator created; existing accounts were not changed.", None, None);
    Ok(())
}
pub async fn trust_host(pool: &MySqlPool, args: &[String]) -> Result<()> {
    ensure!(
        !table_names(pool)
            .await?
            .iter()
            .any(|t| t == "at_asset_host_keys"),
        "Legacy trust-host is disabled after migration 3; use the owned asset host verification workflow"
    );
    ensure!(
        args.len() == 4,
        "trust-host HOST PORT SHA256:FINGERPRINT CONFIRMED_BY"
    );
    ensure!(crate::model::valid_host(&args[0]), "Invalid host");
    let port: u16 = args[1].parse()?;
    ensure!(
        port > 0
            && args[2].starts_with("SHA256:")
            && args[2].len() == 50
            && args[2][7..]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/'),
        "Invalid port or SHA256 fingerprint"
    );
    ensure!(
        !args[3].is_empty() && args[3].len() <= 64,
        "Confirmed-by required"
    );
    sqlx::query("INSERT INTO at_host_keys (host,port,fingerprint,confirmed_by) VALUES (?,?,?,?)")
        .bind(args[0].to_ascii_lowercase())
        .bind(port)
        .bind(&args[2])
        .bind(&args[3])
        .execute(pool)
        .await?;
    crate::logging::event("INFO", "trusted_host_added", "Trusted host added; existing pins were not changed.", None, None);
    Ok(())
}
