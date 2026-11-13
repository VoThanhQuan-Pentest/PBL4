ALTER TABLE siem_response_actions ADD COLUMN verified_event_id VARCHAR(64) NULL;
ALTER TABLE siem_containment_actions ADD COLUMN verified_event_id VARCHAR(64) NULL;
