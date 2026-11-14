CREATE TABLE siem_rule_catalog (
 rule_id VARCHAR(128) NOT NULL PRIMARY KEY, version BIGINT NOT NULL DEFAULT 0,
 active_revision VARCHAR(64) NULL, active_hash CHAR(64) NULL, state VARCHAR(32) NOT NULL DEFAULT 'UNVERIFIED',
 updated_at DATETIME(6) NOT NULL
) ENGINE=InnoDB;
CREATE TABLE siem_rule_revisions (
 id VARCHAR(64) NOT NULL PRIMARY KEY, rule_id VARCHAR(128) NOT NULL, definition_json JSON NOT NULL,
 definition_hash CHAR(64) NOT NULL, author_id VARCHAR(64) NOT NULL, reason VARCHAR(2000) NOT NULL,
 request_id VARCHAR(64) NOT NULL UNIQUE, created_at DATETIME(6) NOT NULL, INDEX idx_rule_revision(rule_id,created_at)
) ENGINE=InnoDB;
CREATE TABLE siem_rule_jobs (
 id VARCHAR(64) NOT NULL PRIMARY KEY, request_id VARCHAR(64) NOT NULL UNIQUE,
 revision_id VARCHAR(64) NOT NULL, rule_id VARCHAR(128) NOT NULL, actor_id VARCHAR(64) NOT NULL,
 action VARCHAR(16) NOT NULL, state VARCHAR(32) NOT NULL, attempts INT NOT NULL DEFAULT 0, reason VARCHAR(2000) NOT NULL,
 base_hash CHAR(64) NULL, timeframe_end DATETIME(6) NULL, range_minutes INT NULL,
 result_json JSON NULL, error_code VARCHAR(100) NULL,
 created_at DATETIME(6) NOT NULL, started_at DATETIME(6) NULL, completed_at DATETIME(6) NULL,
 INDEX idx_rule_job_state(state,created_at)
) ENGINE=InnoDB;

CREATE TABLE siem_rule_job_events (
 request_id VARCHAR(64) NOT NULL PRIMARY KEY, job_id VARCHAR(64) NOT NULL,
 actor_id VARCHAR(64) NOT NULL, reason VARCHAR(2000) NOT NULL, created_at DATETIME(6) NOT NULL
) ENGINE=InnoDB;
