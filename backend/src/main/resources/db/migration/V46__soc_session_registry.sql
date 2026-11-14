CREATE TABLE auth_sessions (
 id VARCHAR(64) NOT NULL PRIMARY KEY,
 user_id VARCHAR(64) NOT NULL,
 token_fingerprint CHAR(64) NOT NULL,
 session_pseudonym VARCHAR(64) NULL,
 auth_version BIGINT NOT NULL,
 issued_at DATETIME(6) NOT NULL,
 expires_at DATETIME(6) NOT NULL,
 last_seen_at DATETIME(6) NOT NULL,
 first_ip VARCHAR(64) NULL,
 last_ip VARCHAR(64) NULL,
 browser_family VARCHAR(32) NULL,
 state VARCHAR(16) NOT NULL DEFAULT 'ACTIVE',
 revoked_at DATETIME(6) NULL,
 reason VARCHAR(2000) NULL,
 UNIQUE KEY uq_auth_session_fingerprint (token_fingerprint),
 INDEX idx_auth_session_user (user_id,issued_at,id),
 INDEX idx_auth_session_expiry (expires_at)
) ENGINE=InnoDB;
CREATE TABLE siem_single_session_revocations (
 request_id VARCHAR(64) NOT NULL PRIMARY KEY,
 incident_id VARCHAR(64) NOT NULL,
 session_id VARCHAR(64) NOT NULL,
 target_user_id VARCHAR(64) NOT NULL,
 actor_user_id VARCHAR(64) NOT NULL,
 reason VARCHAR(2000) NOT NULL,
 created_at DATETIME(6) NOT NULL,
 INDEX idx_session_revoke_incident (incident_id)
) ENGINE=InnoDB;
