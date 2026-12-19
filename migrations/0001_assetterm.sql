-- Additive, namespaced schema. Run only after the read-only inspect-db command.
-- No IF NOT EXISTS: collisions must fail rather than adopt unrelated tables.
CREATE TABLE at_users (
 id CHAR(36) PRIMARY KEY,
 username VARCHAR(64) NOT NULL UNIQUE,
 password_hash VARCHAR(255) NOT NULL,
 enabled BOOLEAN NOT NULL DEFAULT TRUE,
 created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE TABLE at_assets (
 id CHAR(36) PRIMARY KEY,
 owner_id CHAR(36) NOT NULL,
 name VARCHAR(128) NOT NULL,
 host VARCHAR(253) NOT NULL,
 port SMALLINT UNSIGNED NOT NULL,
 username VARCHAR(64) NOT NULL,
 auth_type VARCHAR(16) NOT NULL,
 tags JSON NOT NULL,
 created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
 updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
 INDEX (owner_id),
 FOREIGN KEY (owner_id) REFERENCES at_users(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE TABLE at_host_keys (
 host VARCHAR(253) NOT NULL,
 port SMALLINT UNSIGNED NOT NULL,
 fingerprint VARCHAR(128) NOT NULL,
 confirmed_by VARCHAR(64) NOT NULL,
 confirmed_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
 PRIMARY KEY (host, port)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE TABLE at_connections (
 id CHAR(36) PRIMARY KEY,
 user_id CHAR(36) NOT NULL,
 asset_id CHAR(36) NOT NULL,
 started_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
 ended_at DATETIME(6) NULL,
 state VARCHAR(24) NOT NULL,
 error_code VARCHAR(64) NULL,
 INDEX (user_id, started_at),
 FOREIGN KEY (user_id) REFERENCES at_users(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
