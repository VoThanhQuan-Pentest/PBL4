-- Existing trace_id remains the legacy request correlation value.
ALTER TABLE siem_security_events
 ADD COLUMN otel_trace_id VARCHAR(32) NULL,
 ADD COLUMN otel_span_id VARCHAR(16) NULL;
