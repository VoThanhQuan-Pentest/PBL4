CREATE TABLE siem_incident_groups (
 id VARCHAR(64) NOT NULL PRIMARY KEY, name VARCHAR(120) NOT NULL,
 created_by VARCHAR(64) NOT NULL, create_request_id VARCHAR(64) NOT NULL UNIQUE,
 create_reason VARCHAR(2000) NOT NULL, version BIGINT NOT NULL DEFAULT 0,
 created_at DATETIME(6) NOT NULL, updated_at DATETIME(6) NOT NULL
) ENGINE=InnoDB;
CREATE TABLE siem_incident_group_members (
 group_id VARCHAR(64) NOT NULL, incident_id VARCHAR(64) NOT NULL,
 linked_at DATETIME(6) NOT NULL, PRIMARY KEY(group_id,incident_id), UNIQUE KEY uq_incident_group(incident_id)
) ENGINE=InnoDB;
CREATE TABLE siem_group_operations (
 request_id VARCHAR(64) NOT NULL PRIMARY KEY, group_id VARCHAR(64) NOT NULL,
 incident_id VARCHAR(64) NOT NULL, action VARCHAR(16) NOT NULL, actor_id VARCHAR(64) NOT NULL,
 reason VARCHAR(2000) NOT NULL, created_at DATETIME(6) NOT NULL
) ENGINE=InnoDB;
CREATE TABLE siem_v2_operations (
 request_id VARCHAR(64) NOT NULL PRIMARY KEY, actor_id VARCHAR(64) NOT NULL,
 action VARCHAR(32) NOT NULL, payload_hash CHAR(64) NOT NULL,
 result_id VARCHAR(64) NOT NULL, created_at DATETIME(6) NOT NULL
) ENGINE=InnoDB;
