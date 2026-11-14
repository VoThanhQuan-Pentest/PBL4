ALTER TABLE siem_incidents ADD COLUMN previous_incident_id VARCHAR(64) NULL, ADD COLUMN closed_at DATETIME(6) NULL;
ALTER TABLE siem_incidents ADD INDEX idx_incident_previous (previous_incident_id);
ALTER TABLE siem_ingestion_checkpoint ADD COLUMN scan_until DATETIME(6) NULL;
ALTER TABLE siem_alert_refs ADD COLUMN detection_context JSON NULL, ADD COLUMN detected_at DATETIME(6) NULL;
CREATE TABLE siem_evidence_snapshots (
 id VARCHAR(64) NOT NULL PRIMARY KEY,
 incident_id VARCHAR(64) NOT NULL,
 source_kind VARCHAR(32) NOT NULL,
 source_id VARCHAR(255) NOT NULL,
 content_json JSON NOT NULL,
 checksum CHAR(64) NOT NULL,
 captured_at DATETIME(6) NOT NULL,
 source_status VARCHAR(32) NOT NULL,
 truncated BOOLEAN NOT NULL DEFAULT FALSE,
 UNIQUE KEY uq_case_snapshot (incident_id,source_kind,source_id),
 INDEX idx_snapshot_case (incident_id,captured_at)
) ENGINE=InnoDB;
CREATE TABLE siem_evidence_pins (
 incident_id VARCHAR(64) NOT NULL,
 event_id VARCHAR(64) NOT NULL,
 created_at DATETIME(6) NOT NULL,
 PRIMARY KEY (incident_id,event_id), INDEX idx_pin_event (event_id)
) ENGINE=InnoDB;
CREATE INDEX idx_response_verified_event ON siem_response_actions(verified_event_id);
CREATE INDEX idx_containment_verified_event ON siem_containment_actions(verified_event_id);
