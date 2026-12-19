-- Additive only: legacy assets have no saved credentials and revision zero.
ALTER TABLE at_assets ADD COLUMN revision BIGINT UNSIGNED NOT NULL DEFAULT 0,
 ADD COLUMN has_credentials BOOLEAN NOT NULL DEFAULT FALSE;
CREATE TABLE at_asset_credentials (
 asset_id CHAR(36) PRIMARY KEY,
 key_id VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 nonce BINARY(12) NOT NULL,
 ciphertext MEDIUMBLOB NOT NULL,
 FOREIGN KEY (asset_id) REFERENCES at_assets(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE TABLE at_security_audit (
 id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
 actor_id CHAR(36) NOT NULL,
 asset_id CHAR(36) NOT NULL,
 event VARCHAR(48) NOT NULL,
 occurred_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
 INDEX (actor_id, occurred_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
-- Scope trust to an owned asset: one user's key rotation cannot authorize another's.
CREATE TABLE at_asset_host_keys (
 asset_id CHAR(36) PRIMARY KEY,
 fingerprint VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 confirmed_by CHAR(36) NOT NULL,
 confirmed_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
 FOREIGN KEY (asset_id) REFERENCES at_assets(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
-- Preserve existing pins for existing assets; leave the legacy table intact.
INSERT INTO at_asset_host_keys(asset_id,fingerprint,confirmed_by,confirmed_at)
 SELECT a.id,k.fingerprint,k.confirmed_by,k.confirmed_at
 FROM at_assets a JOIN at_host_keys k ON k.host=a.host AND k.port=a.port;
