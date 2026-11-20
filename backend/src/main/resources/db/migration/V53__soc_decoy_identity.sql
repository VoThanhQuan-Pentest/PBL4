ALTER TABLE siem_security_events ADD COLUMN decoy_id VARCHAR(24) NULL;
ALTER TABLE soc_validation_runs ADD COLUMN decoy_id VARCHAR(24) NULL;
