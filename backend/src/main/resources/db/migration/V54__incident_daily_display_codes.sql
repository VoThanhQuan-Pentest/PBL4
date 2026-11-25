-- Keep the primary key and all existing links. Backfill by creation time in Vietnam.
ALTER TABLE siem_incidents ADD COLUMN display_code VARCHAR(16) NULL;

CREATE TABLE siem_incident_day_counters (
    incident_day DATE PRIMARY KEY,
    last_number INT UNSIGNED NOT NULL,
    CONSTRAINT ck_incident_day_number CHECK (last_number <= 99999)
) ENGINE=InnoDB;

INSERT INTO siem_incident_day_counters (incident_day, last_number)
SELECT DATE(DATE_ADD(ngay_tao, INTERVAL 7 HOUR)), COUNT(*)
FROM siem_incidents
GROUP BY DATE(DATE_ADD(ngay_tao, INTERVAL 7 HOUR));

UPDATE siem_incidents AS incident
JOIN (
    SELECT id, DATE_ADD(ngay_tao, INTERVAL 7 HOUR) AS local_created_at,
        ROW_NUMBER() OVER (
            PARTITION BY DATE(DATE_ADD(ngay_tao, INTERVAL 7 HOUR))
            ORDER BY ngay_tao, id
        ) AS day_number
    FROM siem_incidents
) AS numbered ON numbered.id = incident.id
SET incident.display_code = CONCAT(
    'INC-', DATE_FORMAT(numbered.local_created_at, '%d%m%y'), '-',
    LPAD(numbered.day_number, 5, '0')
);

ALTER TABLE siem_incidents ADD UNIQUE INDEX uq_siem_incident_display_code (display_code);
