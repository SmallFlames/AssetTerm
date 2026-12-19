CREATE TABLE at_user_workspace (
 user_id CHAR(36) PRIMARY KEY,
 revision BIGINT UNSIGNED NOT NULL DEFAULT 0,
 favorites JSON NOT NULL,
 recent JSON NOT NULL,
 FOREIGN KEY (user_id) REFERENCES at_users(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE at_user_activity (
 user_id CHAR(36) NOT NULL,
 id VARCHAR(160) NOT NULL,
 occurred_at BIGINT NOT NULL,
 record JSON NOT NULL,
 PRIMARY KEY (user_id, id),
 INDEX at_activity_time (user_id, occurred_at),
 FOREIGN KEY (user_id) REFERENCES at_users(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
