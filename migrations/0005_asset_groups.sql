CREATE TABLE at_asset_groups (
 id CHAR(36) PRIMARY KEY,
 owner_id CHAR(36) NOT NULL,
 name VARCHAR(64) NOT NULL,
 deleted BOOLEAN NOT NULL DEFAULT FALSE,
 created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
 UNIQUE KEY at_group_owner_name (owner_id, name),
 FOREIGN KEY (owner_id) REFERENCES at_users(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

INSERT IGNORE INTO at_asset_groups (id, owner_id, name)
 SELECT UUID(), a.owner_id, jt.name
 FROM at_assets a
 JOIN JSON_TABLE(a.tags, '$[*]' COLUMNS(name VARCHAR(64) PATH '$')) AS jt
 WHERE CHAR_LENGTH(TRIM(jt.name)) > 0;
