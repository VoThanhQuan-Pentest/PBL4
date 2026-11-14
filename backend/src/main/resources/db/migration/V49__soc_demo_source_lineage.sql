-- Additive source identity; legacy rows stay UNKNOWN (NULL). No IP/time inference.
ALTER TABLE siem_security_events
 ADD COLUMN source_session_id VARCHAR(64) NULL,
 ADD COLUMN source_identity_kind VARCHAR(16) NULL,
 ADD INDEX idx_security_source_session (source_session_id,event_timestamp);

CREATE TABLE siem_incident_source_events (
 rule_id VARCHAR(128) NOT NULL,
 event_id VARCHAR(64) NOT NULL,
 incident_id VARCHAR(64) NOT NULL,
 source_index VARCHAR(255) NOT NULL,
 source_document_id VARCHAR(255) NOT NULL,
 created_at DATETIME(6) NOT NULL,
 PRIMARY KEY (rule_id,event_id),
 INDEX idx_incident_direct_source (incident_id,event_id)
) ENGINE=InnoDB;

CREATE TABLE soc_validation_runs (
 id VARCHAR(64) NOT NULL PRIMARY KEY,
 request_id VARCHAR(64) NOT NULL,
 creator_id VARCHAR(64) NOT NULL,
 scenario VARCHAR(32) NOT NULL,
 state VARCHAR(16) NOT NULL,
 phase VARCHAR(32) NOT NULL,
 result_code VARCHAR(64) NULL,
 version BIGINT NOT NULL DEFAULT 0,
 user_a VARCHAR(64) NULL,
 user_b VARCHAR(64) NULL,
 source_event_id VARCHAR(64) NULL,
 incident_id VARCHAR(64) NULL,
 response_request_id VARCHAR(64) NULL,
 created_at DATETIME(6) NOT NULL,
 deadline_at DATETIME(6) NOT NULL,
 phase_deadline_at DATETIME(6) NULL,
 updated_at DATETIME(6) NOT NULL,
 UNIQUE KEY uq_validation_request (creator_id,request_id),
 INDEX idx_validation_active (state,deadline_at)
) ENGINE=InnoDB;
CREATE TABLE soc_validation_challenges (
 id VARCHAR(64) NOT NULL PRIMARY KEY,
 run_id VARCHAR(64) NOT NULL,
 request_id VARCHAR(64) NOT NULL,
 kind VARCHAR(24) NOT NULL,
 context_label VARCHAR(8) NOT NULL,
 nonce_hash CHAR(64) NOT NULL,
 created_at DATETIME(6) NOT NULL,
 expires_at DATETIME(6) NOT NULL,
 consumed_at DATETIME(6) NULL,
 UNIQUE KEY uq_validation_challenge_request (run_id,request_id),
 UNIQUE KEY uq_validation_nonce (nonce_hash),
 INDEX idx_validation_challenge_run (run_id,kind,context_label)
) ENGINE=InnoDB;
CREATE TABLE soc_validation_observations (
 challenge_id VARCHAR(64) NOT NULL PRIMARY KEY,
 run_id VARCHAR(64) NOT NULL,
 kind VARCHAR(24) NOT NULL,
 context_label VARCHAR(8) NOT NULL,
 user_id VARCHAR(64) NULL,
 session_id VARCHAR(64) NULL,
 auth_version BIGINT NULL,
 http_status INT NOT NULL,
 proof_code VARCHAR(64) NOT NULL,
 source_event_id VARCHAR(64) NULL,
 response_request_id VARCHAR(64) NULL,
 observed_at DATETIME(6) NOT NULL,
 INDEX idx_validation_observation_run (run_id,kind,context_label)
) ENGINE=InnoDB;
