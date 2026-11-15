-- Automatic demo response is OFF until explicitly armed. Existing manual rows are preserved.
ALTER TABLE siem_prevention_policies MODIFY policy_json MEDIUMTEXT NOT NULL;
CREATE TABLE soc_automation_lock (id INT PRIMARY KEY) ENGINE=InnoDB;
INSERT INTO soc_automation_lock VALUES (1);
CREATE TABLE soc_automation_sessions (
 id VARCHAR(64) PRIMARY KEY, request_id VARCHAR(64) NOT NULL, creator_id VARCHAR(64) NOT NULL,
 mode VARCHAR(12) NOT NULL, scenario VARCHAR(32) NOT NULL, state VARCHAR(24) NOT NULL,
 targets_json JSON NOT NULL, revisions_json JSON NOT NULL, reason VARCHAR(2000) NOT NULL,
 created_at DATETIME(6) NOT NULL, expires_at DATETIME(6) NOT NULL, stopped_at DATETIME(6) NULL,
 version BIGINT NOT NULL DEFAULT 0, UNIQUE KEY uq_automation_start (creator_id,request_id),
 INDEX idx_automation_active (state,expires_at)
) ENGINE=InnoDB;
CREATE TABLE soc_automation_candidates (
 alert_id VARCHAR(255) PRIMARY KEY, session_id VARCHAR(64) NOT NULL, incident_id VARCHAR(64) NOT NULL,
 rule_id VARCHAR(128) NOT NULL, source_ip VARCHAR(45) NULL, alerted_at DATETIME(6) NOT NULL,
 context_json JSON NOT NULL, state VARCHAR(32) NOT NULL DEFAULT 'PENDING', reason VARCHAR(128) NULL,
 created_at DATETIME(6) NOT NULL, INDEX idx_automation_pending (state,created_at), INDEX idx_automation_candidate_session (session_id,state,created_at)
) ENGINE=InnoDB;
CREATE TABLE soc_automation_decisions (
 id VARCHAR(64) PRIMARY KEY, session_id VARCHAR(64) NOT NULL, incident_id VARCHAR(64) NOT NULL,
 rule_id VARCHAR(128) NOT NULL, target_type VARCHAR(12) NOT NULL, target VARCHAR(64) NOT NULL,
 action VARCHAR(24) NOT NULL, state VARCHAR(32) NOT NULL, reason VARCHAR(2000) NOT NULL,
 evidence_key CHAR(64) NOT NULL UNIQUE, block_id VARCHAR(64) NULL, policy_version BIGINT NULL,
 created_at DATETIME(6) NOT NULL, expires_at DATETIME(6) NULL, released_at DATETIME(6) NULL,
 cooldown_until DATETIME(6) NULL, released_by VARCHAR(64) NULL, release_reason VARCHAR(2000) NULL,
 version BIGINT NOT NULL DEFAULT 0, INDEX idx_automation_decision_target (target_type,target,created_at),
 INDEX idx_automation_decision_session (session_id,created_at)
) ENGINE=InnoDB;
CREATE TABLE soc_automation_evidence (
 decision_id VARCHAR(64) NOT NULL, ordinal INT NOT NULL, source_index VARCHAR(255) NOT NULL,
 source_document_id VARCHAR(255) NOT NULL, request_id VARCHAR(64) NOT NULL, occurred_at DATETIME(6) NOT NULL,
 snapshot_json JSON NOT NULL, PRIMARY KEY (decision_id,ordinal)
) ENGINE=InnoDB;
CREATE TABLE soc_automation_mutations (
 actor_id VARCHAR(64) NOT NULL, request_id VARCHAR(64) NOT NULL, operation_hash CHAR(64) NOT NULL,
 result_id VARCHAR(64) NOT NULL, PRIMARY KEY(actor_id,request_id)
) ENGINE=InnoDB;

ALTER TABLE soc_validation_runs ADD COLUMN automation_session_id VARCHAR(64) NULL;
ALTER TABLE soc_validation_observations ADD COLUMN observed_request_id VARCHAR(64) NULL;

ALTER TABLE siem_prevention_events ADD COLUMN provenance VARCHAR(16) NOT NULL DEFAULT 'UNVERIFIED';

ALTER TABLE siem_security_events ADD INDEX idx_automation_request_trace (trace_id,event_timestamp);
ALTER TABLE soc_validation_observations ADD INDEX idx_validation_observed_request (observed_request_id);
