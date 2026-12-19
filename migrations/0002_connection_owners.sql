-- Additive ownership metadata; legacy rows have no owner and are never auto-recovered.
CREATE TABLE at_connection_owners (
 connection_id CHAR(36) PRIMARY KEY,
 instance_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 INDEX (instance_id),
 FOREIGN KEY (connection_id) REFERENCES at_connections(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
