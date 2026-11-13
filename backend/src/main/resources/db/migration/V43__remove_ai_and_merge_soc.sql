-- One-way SOC simplification. Run only after the private full DB backup and
-- checksum-bound AI archive receipt have been created on the target host.
CREATE TABLE IF NOT EXISTS siem_ai_archive_receipts (
    id CHAR(36) NOT NULL PRIMARY KEY,
    archive_sha256 CHAR(64) NOT NULL,
    archive_file_name VARCHAR(180) NOT NULL,
    source_schema_version INT NOT NULL,
    table_counts_json JSON NOT NULL,
    archived_at DATETIME(6) NOT NULL,
    consumed_at DATETIME(6) NULL,
    INDEX idx_ai_archive_receipt_gate (source_schema_version, consumed_at, archived_at),
    CONSTRAINT ck_ai_archive_source_schema CHECK (source_schema_version = 42),
    CONSTRAINT ck_ai_archive_sha_length CHECK (CHAR_LENGTH(archive_sha256) = 64)
) ENGINE=InnoDB;

DROP PROCEDURE IF EXISTS ff_remove_ai_merge_soc_v43;
DELIMITER $$
CREATE PROCEDURE ff_remove_ai_merge_soc_v43()
BEGIN
    DECLARE v_receipt_id CHAR(36) DEFAULT NULL;
    DECLARE v_receipt_sha CHAR(64) DEFAULT NULL;
    DECLARE v_receipt_counts JSON DEFAULT NULL;
    DECLARE v_ai_incidents BIGINT DEFAULT 0;
    DECLARE v_non_default_policy BIGINT DEFAULT 0;
    DECLARE CONTINUE HANDLER FOR NOT FOUND SET v_receipt_id = NULL;

    SELECT id, archive_sha256, table_counts_json
      INTO v_receipt_id, v_receipt_sha, v_receipt_counts
      FROM siem_ai_archive_receipts
     WHERE source_schema_version = 42
       AND consumed_at IS NULL
       AND archived_at >= UTC_TIMESTAMP(6) - INTERVAL 24 HOUR
     ORDER BY archived_at DESC, id DESC
     LIMIT 1;

    SELECT COUNT(*) INTO v_ai_incidents
      FROM siem_incidents i
     WHERE i.origin = 'UEBA'
        OR i.detector_model_version IS NOT NULL
        OR i.incident_nature = 'ACCOUNT_BEHAVIOR_ANOMALY'
        OR EXISTS (SELECT 1 FROM siem_postlogin_decisions d WHERE d.incident_id = i.id);

    SELECT COUNT(*) INTO v_non_default_policy
      FROM siem_postlogin_policy
     WHERE id <> 'postlogin-project-limited-v1'
        OR mode <> 'OFF'
        OR account_allowlist_json <> '[]'
        OR model_version <> 'postlogin-legacy-f3-project-v1'
        OR model_manifest_sha256 IS NOT NULL;

    IF v_receipt_id IS NULL THEN
        IF v_ai_incidents > 0
           OR (SELECT COUNT(*) FROM siem_account_behavior_windows) > 0
           OR (SELECT COUNT(*) FROM siem_ueba_model_jobs) > 0
           OR (SELECT COUNT(*) FROM siem_ueba_shadow_runs) > 0
           OR (SELECT COUNT(*) FROM siem_ueba_shadow_deliveries) > 0
           OR (SELECT COUNT(*) FROM siem_postlogin_decisions) > 0
           OR (SELECT COUNT(*) FROM siem_postlogin_holds) > 0
           OR (SELECT COUNT(*) FROM siem_postlogin_reviews) > 0
           OR (SELECT COUNT(*) FROM siem_shadow_assessments) > 0
           OR v_non_default_policy > 0
           OR (SELECT COUNT(*) FROM siem_postlogin_policy) > 1 THEN
            SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'V43 requires a checksum-bound AI archive when schema-42 AI data exists.';
        END IF;
        SET v_receipt_sha = 'NO_ARCHIVE_REQUIRED_EMPTY_AI_STATE';
    ELSE
        IF CHAR_LENGTH(v_receipt_sha) <> 64
           OR JSON_CONTAINS_PATH(v_receipt_counts, 'all',
                '$.ai_incident_count',
                '$.siem_account_behavior_windows',
                '$.siem_ueba_model_jobs',
                '$.siem_ueba_shadow_runs',
                '$.siem_ueba_shadow_deliveries',
                '$.siem_postlogin_policy',
                '$.siem_postlogin_decisions',
                '$.siem_postlogin_holds',
                '$.siem_postlogin_reviews',
                '$.siem_shadow_assessments') <> 1 THEN
            SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'V43 requires a valid checksum-bound schema-42 AI archive receipt.';
        END IF;

        IF JSON_TYPE(JSON_EXTRACT(v_receipt_counts, '$.ai_incident_count')) NOT IN ('INTEGER','UNSIGNED INTEGER')
           OR JSON_TYPE(JSON_EXTRACT(v_receipt_counts, '$.siem_account_behavior_windows')) NOT IN ('INTEGER','UNSIGNED INTEGER')
           OR JSON_TYPE(JSON_EXTRACT(v_receipt_counts, '$.siem_ueba_model_jobs')) NOT IN ('INTEGER','UNSIGNED INTEGER')
           OR JSON_TYPE(JSON_EXTRACT(v_receipt_counts, '$.siem_ueba_shadow_runs')) NOT IN ('INTEGER','UNSIGNED INTEGER')
           OR JSON_TYPE(JSON_EXTRACT(v_receipt_counts, '$.siem_ueba_shadow_deliveries')) NOT IN ('INTEGER','UNSIGNED INTEGER')
           OR JSON_TYPE(JSON_EXTRACT(v_receipt_counts, '$.siem_postlogin_policy')) NOT IN ('INTEGER','UNSIGNED INTEGER')
           OR JSON_TYPE(JSON_EXTRACT(v_receipt_counts, '$.siem_postlogin_decisions')) NOT IN ('INTEGER','UNSIGNED INTEGER')
           OR JSON_TYPE(JSON_EXTRACT(v_receipt_counts, '$.siem_postlogin_holds')) NOT IN ('INTEGER','UNSIGNED INTEGER')
           OR JSON_TYPE(JSON_EXTRACT(v_receipt_counts, '$.siem_postlogin_reviews')) NOT IN ('INTEGER','UNSIGNED INTEGER')
           OR JSON_TYPE(JSON_EXTRACT(v_receipt_counts, '$.siem_shadow_assessments')) NOT IN ('INTEGER','UNSIGNED INTEGER') THEN
            SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'V43 archive row counts must be nonnegative JSON integers.';
        END IF;

        IF CAST(JSON_UNQUOTE(JSON_EXTRACT(v_receipt_counts, '$.ai_incident_count')) AS UNSIGNED) <> v_ai_incidents
           OR CAST(JSON_UNQUOTE(JSON_EXTRACT(v_receipt_counts, '$.siem_account_behavior_windows')) AS UNSIGNED)
                <> (SELECT COUNT(*) FROM siem_account_behavior_windows)
           OR CAST(JSON_UNQUOTE(JSON_EXTRACT(v_receipt_counts, '$.siem_ueba_model_jobs')) AS UNSIGNED)
                <> (SELECT COUNT(*) FROM siem_ueba_model_jobs)
           OR CAST(JSON_UNQUOTE(JSON_EXTRACT(v_receipt_counts, '$.siem_ueba_shadow_runs')) AS UNSIGNED)
                <> (SELECT COUNT(*) FROM siem_ueba_shadow_runs)
           OR CAST(JSON_UNQUOTE(JSON_EXTRACT(v_receipt_counts, '$.siem_ueba_shadow_deliveries')) AS UNSIGNED)
                <> (SELECT COUNT(*) FROM siem_ueba_shadow_deliveries)
           OR CAST(JSON_UNQUOTE(JSON_EXTRACT(v_receipt_counts, '$.siem_postlogin_policy')) AS UNSIGNED)
                <> (SELECT COUNT(*) FROM siem_postlogin_policy)
           OR CAST(JSON_UNQUOTE(JSON_EXTRACT(v_receipt_counts, '$.siem_postlogin_decisions')) AS UNSIGNED)
                <> (SELECT COUNT(*) FROM siem_postlogin_decisions)
           OR CAST(JSON_UNQUOTE(JSON_EXTRACT(v_receipt_counts, '$.siem_postlogin_holds')) AS UNSIGNED)
                <> (SELECT COUNT(*) FROM siem_postlogin_holds)
           OR CAST(JSON_UNQUOTE(JSON_EXTRACT(v_receipt_counts, '$.siem_postlogin_reviews')) AS UNSIGNED)
                <> (SELECT COUNT(*) FROM siem_postlogin_reviews)
           OR CAST(JSON_UNQUOTE(JSON_EXTRACT(v_receipt_counts, '$.siem_shadow_assessments')) AS UNSIGNED)
                <> (SELECT COUNT(*) FROM siem_shadow_assessments) THEN
            SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'V43 AI archive counts do not match the stopped schema-42 source.';
        END IF;
    END IF;

    IF EXISTS (
        SELECT 1 FROM siem_incidents i
        JOIN siem_containment_actions c ON c.incident_id = i.id
        WHERE (i.origin = 'UEBA' OR i.detector_model_version IS NOT NULL
               OR i.incident_nature = 'ACCOUNT_BEHAVIOR_ANOMALY'
               OR EXISTS (SELECT 1 FROM siem_postlogin_decisions d WHERE d.incident_id = i.id))
          AND c.status IN ('PENDING','FAILED')
    ) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Resolve pending or failed containment before V43.';
    END IF;

    IF EXISTS (
        SELECT 1 FROM siem_incidents i
        JOIN siem_attack_signatures s ON s.source_incident_id = i.id
        WHERE (i.origin = 'UEBA' OR i.detector_model_version IS NOT NULL
               OR i.incident_nature = 'ACCOUNT_BEHAVIOR_ANOMALY'
               OR EXISTS (SELECT 1 FROM siem_postlogin_decisions d WHERE d.incident_id = i.id))
          AND s.status IN ('PUBLISHING','DEACTIVATING')
    ) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Resolve in-flight gateway signatures before V43.';
    END IF;

    IF EXISTS (
        SELECT 1 FROM siem_incidents i
        JOIN siem_attack_signatures s ON s.source_incident_id = i.id
        WHERE (i.origin = 'UEBA' OR i.detector_model_version IS NOT NULL
               OR i.incident_nature = 'ACCOUNT_BEHAVIOR_ANOMALY'
               OR EXISTS (SELECT 1 FROM siem_postlogin_decisions d WHERE d.incident_id = i.id))
          AND s.status = 'ACTIVE'
          AND (s.approved_by_user_id IS NULL OR s.tested_definition_hash IS NULL)
    ) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Review active unapproved gateway signatures before V43.';
    END IF;

    IF EXISTS (
        SELECT 1 FROM siem_incidents i
        JOIN siem_ip_blocks b ON b.incident_id = i.id
        LEFT JOIN siem_prevention_policies p ON p.version =
            CASE WHEN b.revoked_at IS NULL THEN b.published_policy_version ELSE b.revoke_policy_version END
        WHERE (i.origin = 'UEBA' OR i.detector_model_version IS NOT NULL
               OR i.incident_nature = 'ACCOUNT_BEHAVIOR_ANOMALY'
               OR EXISTS (SELECT 1 FROM siem_postlogin_decisions d WHERE d.incident_id = i.id))
          AND b.revoked_at IS NULL
          AND (b.expires_at IS NULL OR b.expires_at > UTC_TIMESTAMP(6))
          AND (p.acknowledged_at IS NULL)
    ) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Wait for gateway ACK on active incident-linked IP blocks before V43.';
    END IF;

    CREATE TEMPORARY TABLE tmp_v43_ai_incidents (
        source_id VARCHAR(64) NOT NULL PRIMARY KEY,
        bridge_id VARCHAR(64) NULL,
        target_user_id VARCHAR(64) NULL
    ) ENGINE=InnoDB;

    INSERT INTO tmp_v43_ai_incidents (source_id, bridge_id, target_user_id)
    SELECT i.id,
           CASE WHEN
                EXISTS (SELECT 1 FROM siem_containment_actions c WHERE c.incident_id = i.id)
             OR EXISTS (SELECT 1 FROM siem_response_actions r WHERE r.incident_id = i.id)
             OR EXISTS (SELECT 1 FROM siem_ip_blocks b WHERE b.incident_id = i.id)
             OR EXISTS (SELECT 1 FROM siem_recurrence_episodes e WHERE e.incident_id = i.id)
             OR EXISTS (SELECT 1 FROM siem_attack_signatures s WHERE s.source_incident_id = i.id)
             OR EXISTS (SELECT 1 FROM siem_response_requests r WHERE r.target_id = i.id)
             OR EXISTS (SELECT 1 FROM siem_incident_history h WHERE h.incident_id = i.id
                        AND h.action IN ('CUSTOMER_SESSIONS_REVOKED','ACCOUNT_ISOLATED',
                            'ACCOUNT_ISOLATION_RELEASED','RESPONSE_RECOVERY_VERIFIED',
                            'ESCALATE','RETURN_TO_L1'))
                THEN CONCAT('sc-', LEFT(SHA2(CONCAT('soc-control-review-v43:', i.id), 256), 61))
                ELSE NULL END,
           i.target_user_id
      FROM siem_incidents i
     WHERE i.origin = 'UEBA'
        OR i.detector_model_version IS NOT NULL
        OR i.incident_nature = 'ACCOUNT_BEHAVIOR_ANOMALY'
        OR EXISTS (SELECT 1 FROM siem_postlogin_decisions d WHERE d.incident_id = i.id);

    INSERT INTO siem_incidents
        (id, grouping_key, service_id, rule_id, source_ip, bucket_start, title,
         source_severity, score, severity, classification, classification_reason,
         missing_data, status, conclusion, assignee_user_id, manual_investigate_override,
         alert_count, distinct_rule_count, first_seen, last_seen, ngay_tao, updated_at,
         version, origin, target_user_id, incident_nature)
    SELECT t.bridge_id, CONCAT('soc-control-review-v43:', SHA2(t.source_id, 256)),
           NULL, 'SOC_CONTROL_REVIEW', i.source_ip, i.bucket_start,
           'SOC control review', 'HIGH', 100, 'HIGH', 'INVESTIGATE',
           'Historical operator-approved controls retained after SOC workflow consolidation.',
           TRUE, 'NEW', 'UNREVIEWED', NULL, FALSE, 0, 0,
           i.first_seen, i.last_seen, i.ngay_tao, UTC_TIMESTAMP(6), 0,
           'MANUAL', t.target_user_id, 'SECURITY_DETECTION'
      FROM tmp_v43_ai_incidents t
      JOIN siem_incidents i ON i.id = t.source_id
     WHERE t.bridge_id IS NOT NULL;

    INSERT INTO siem_incident_history
        (id, incident_id, actor_user_id, action, previous_value, new_value, detail, ngay_tao)
    SELECT CONCAT('scm-', LEFT(SHA2(CONCAT(t.source_id, ':', h.id), 256), 60)),
           t.bridge_id, h.actor_user_id,
           CASE WHEN h.action IN ('ESCALATE','RETURN_TO_L1') THEN 'SOC_ASSIGNMENT_HANDOFF' ELSE h.action END,
           CASE WHEN h.action IN ('ESCALATE','RETURN_TO_L1') THEN 'IN_PROGRESS' ELSE h.previous_value END,
           CASE WHEN h.action IN ('ESCALATE','RETURN_TO_L1') THEN 'IN_PROGRESS' ELSE h.new_value END,
           CASE WHEN h.action IN ('ESCALATE','RETURN_TO_L1')
                THEN 'Historical ownership handoff retained under the unified SOC role.'
                ELSE h.detail END,
           h.ngay_tao
      FROM siem_incident_history h
      JOIN tmp_v43_ai_incidents t ON t.source_id = h.incident_id
     WHERE t.bridge_id IS NOT NULL
       AND h.action IN ('CUSTOMER_SESSIONS_REVOKED','ACCOUNT_ISOLATED',
           'ACCOUNT_ISOLATION_RELEASED','RESPONSE_RECOVERY_VERIFIED',
           'ESCALATE','RETURN_TO_L1','CLAIM','UNCLAIM','CLOSE','REOPEN');

    INSERT INTO siem_incident_history
        (id, incident_id, actor_user_id, action, previous_value, new_value, detail, ngay_tao)
    SELECT CONCAT('scm-audit-', LEFT(SHA2(CONCAT(t.source_id, ':', t.bridge_id), 256), 54)),
           t.bridge_id, NULL, 'SOC_CONTROL_REPARENTED', t.source_id, t.bridge_id,
           CONCAT('Operator-approved control history retained. AI case archive SHA-256: ', v_receipt_sha),
           UTC_TIMESTAMP(6)
      FROM tmp_v43_ai_incidents t
     WHERE t.bridge_id IS NOT NULL;

    UPDATE siem_containment_actions c
    JOIN tmp_v43_ai_incidents t ON t.source_id = c.incident_id AND t.bridge_id IS NOT NULL
       SET c.incident_id = t.bridge_id;
    UPDATE siem_response_actions r
    JOIN tmp_v43_ai_incidents t ON t.source_id = r.incident_id AND t.bridge_id IS NOT NULL
       SET r.incident_id = t.bridge_id;
    UPDATE siem_ip_blocks b
    JOIN tmp_v43_ai_incidents t ON t.source_id = b.incident_id AND t.bridge_id IS NOT NULL
       SET b.incident_id = t.bridge_id;
    UPDATE siem_recurrence_episodes e
    JOIN tmp_v43_ai_incidents t ON t.source_id = e.incident_id AND t.bridge_id IS NOT NULL
       SET e.incident_id = t.bridge_id;
    UPDATE siem_attack_signatures s
    JOIN tmp_v43_ai_incidents t ON t.source_id = s.source_incident_id AND t.bridge_id IS NOT NULL
       SET s.source_incident_id = t.bridge_id;
    UPDATE siem_response_requests r
    JOIN tmp_v43_ai_incidents t ON t.source_id = r.target_id AND t.bridge_id IS NOT NULL
       SET r.target_id = t.bridge_id;
    UPDATE siem_evidence_refs r
    JOIN tmp_v43_ai_incidents t ON t.source_id = r.incident_id AND t.bridge_id IS NOT NULL
       SET r.incident_id = t.bridge_id;
    UPDATE siem_alert_refs r
    JOIN tmp_v43_ai_incidents t ON t.source_id = r.incident_id AND t.bridge_id IS NOT NULL
       SET r.incident_id = t.bridge_id;
    UPDATE siem_auth_findings f
    JOIN tmp_v43_ai_incidents t ON t.source_id = f.incident_id
       SET f.incident_id = t.bridge_id;

    DELETE r FROM siem_evidence_refs r JOIN tmp_v43_ai_incidents t
      ON t.source_id = r.incident_id AND t.bridge_id IS NULL;
    DELETE r FROM siem_alert_refs r JOIN tmp_v43_ai_incidents t
      ON t.source_id = r.incident_id AND t.bridge_id IS NULL;
    DELETE i FROM siem_incidents i JOIN tmp_v43_ai_incidents t ON t.source_id = i.id;
    DROP TEMPORARY TABLE tmp_v43_ai_incidents;

    UPDATE tbl_nguoi_dung
       SET role = 'SOC', auth_version = COALESCE(auth_version, 0) + 1
     WHERE REPLACE(REPLACE(LOWER(TRIM(role)), '_', ' '), '-', ' ') IN (
            'soc', 'role soc', 'soc l1', 'role soc l1', 'soc l2', 'role soc l2',
            'analyst', 'security analyst', 'chuyen vien an ninh', 'chuyen vien bao mat');

    UPDATE siem_auth_correlation_policy
       SET definition_version = 'AUTH_INVESTIGATION_V2', updated_at = UTC_TIMESTAMP(6)
     WHERE id = 1;

    IF v_receipt_id IS NOT NULL THEN
        UPDATE siem_ai_archive_receipts SET consumed_at = UTC_TIMESTAMP(6) WHERE id = v_receipt_id;
    END IF;

END$$
DELIMITER ;

CALL ff_remove_ai_merge_soc_v43();
DROP PROCEDURE ff_remove_ai_merge_soc_v43;

DROP INDEX idx_siem_incident_tier_status ON siem_incidents;
ALTER TABLE siem_incidents
    DROP COLUMN queue_tier,
    DROP COLUMN detector_model_version;

DROP INDEX idx_siem_event_aggregation ON siem_security_events;
DROP INDEX idx_siem_event_retention ON siem_security_events;
ALTER TABLE siem_security_events
    DROP COLUMN aggregated_at,
    DROP COLUMN telemetry_contract_version,
    DROP COLUMN endpoint_category;
CREATE INDEX idx_siem_event_retention ON siem_security_events (event_timestamp, exported_at);

DROP TABLE siem_postlogin_reviews;
DROP TABLE siem_postlogin_holds;
DROP TABLE siem_postlogin_decisions;
DROP TABLE siem_postlogin_policy;
DROP TABLE siem_shadow_assessments;
DROP TABLE siem_ueba_shadow_deliveries;
DROP TABLE siem_ueba_shadow_runs;
DROP TABLE siem_account_behavior_windows;
DROP TABLE siem_ueba_model_jobs;
