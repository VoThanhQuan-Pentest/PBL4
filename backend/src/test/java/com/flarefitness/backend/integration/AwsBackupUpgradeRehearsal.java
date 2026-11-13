package com.flarefitness.backend.integration;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.UUID;
import org.flywaydb.core.Flyway;

/** Opt-in local rehearsal of the schema-42 to schema-43 migration on an imported backup. */
public final class AwsBackupUpgradeRehearsal {
    private static final String URL = "jdbc:mysql://127.0.0.1:3306/flare_rehearsal"
            + "?useSSL=false&allowPublicKeyRetrieval=true&connectionTimeZone=UTC";
    private static final Set<String> REMOVED_TABLES = Set.of(
            "siem_account_behavior_windows", "siem_ueba_model_jobs", "siem_ueba_shadow_runs",
            "siem_ueba_shadow_deliveries", "siem_postlogin_policy", "siem_postlogin_decisions",
            "siem_postlogin_holds", "siem_postlogin_reviews", "siem_shadow_assessments");
    private static final Set<String> CHANGED_TABLES = Set.of(
            "flyway_schema_history", "tbl_nguoi_dung", "siem_incidents", "siem_incident_history",
            "siem_containment_actions", "siem_response_actions", "siem_ip_blocks",
            "siem_recurrence_episodes", "siem_attack_signatures", "siem_response_requests",
            "siem_evidence_refs", "siem_alert_refs", "siem_auth_findings",
            "siem_auth_correlation_policy", "siem_security_events");
    private static final Map<String, Set<String>> REMOVED_COLUMNS = Map.of(
            "siem_incidents", Set.of("queue_tier", "detector_model_version"),
            "siem_security_events", Set.of("aggregated_at", "telemetry_contract_version", "endpoint_category"));
    private static final String[] AI_TABLES = REMOVED_TABLES.stream().sorted().toArray(String[]::new);
    private static final ObjectMapper JSON = new ObjectMapper();

    private AwsBackupUpgradeRehearsal() { }

    public static void main(String[] args) throws Exception {
        Map<String, Object> evidence = new LinkedHashMap<>();
        evidence.put("passed", false);
        evidence.put("scope", "LOCAL_ONLY_IMMUTABLE_BACKUP_SCHEMA_42_TO_43");
        evidence.put("observed_at", Instant.now().toString());
        String stage = "INPUT_VALIDATION";
        Path output = Path.of("/evidence/helper.json");
        try {
            require(args.length == 0, "No arguments or external database URLs permitted");
            require("DISPOSABLE_LOCAL_ONLY".equals(System.getenv("REHEARSAL_MODE")), "Opt-in required");
            require("42".equals(System.getenv("REHEARSAL_SOURCE_SCHEMA")), "Schema-42 checkpoint required");
            String password = System.getenv("MYSQL_ROOT_PASSWORD");
            require(password != null && password.length() >= 32, "Private disposable credential required");
            String backupSha = System.getenv("REHEARSAL_BACKUP_SHA256");
            require(backupSha != null && backupSha.matches("[0-9a-f]{64}"), "Bound backup checksum required");

            Flyway flyway = Flyway.configure().dataSource(URL, "root", password)
                    .locations("filesystem:/rehearsal/migrations").cleanDisabled(true)
                    .baselineOnMigrate(false).validateOnMigrate(true).load();
            Flyway sourceValidator = Flyway.configure().configuration(flyway.getConfiguration()).target("42").load();
            try (Connection connection = DriverManager.getConnection(URL, "root", password)) {
                try (Statement statement = connection.createStatement()) {
                    statement.execute("SET time_zone = '+00:00'");
                }
                stage = "SOURCE_SCHEMA_42_VALIDATION";
                require("42".equals(flyway.info().current().getVersion().getVersion()),
                        "Imported checkpoint is not schema 42");
                sourceValidator.validate();
                require(flyway.info().pending().length == 1, "Exactly V43 must be pending");
                Set<String> sourceTables = tables(connection);
                require(sourceTables.containsAll(REMOVED_TABLES), "Schema-42 AI tables are incomplete");
                long historyRows = count(connection, "SELECT COUNT(*) FROM flyway_schema_history");

                stage = "DISPOSABLE_FIXTURE_AND_ARCHIVE_GATE";
                String suffix = UUID.randomUUID().toString().replace("-", "");
                String actorId = "rehearsal-soc-" + suffix.substring(0, 24);
                String actorName = "rehearsal_soc_" + suffix.substring(0, 20);
                String sourceIncidentId = "rehearsal-ai-" + suffix.substring(0, 24);
                String containmentId = "rehearsal-contain-" + suffix.substring(0, 20);
                String evidenceId = "rehearsal-evidence-" + suffix.substring(0, 18);
                String alertId = "rehearsal-alert-" + suffix.substring(0, 20);
                String findingId = "rehearsal-finding-" + suffix.substring(0, 20);
                String behaviorId = "rehearsal-window-" + suffix.substring(0, 20);
                LocalDateTime now = LocalDateTime.now(ZoneOffset.UTC).withNano(0);
                insertSocUser(connection, actorId, actorName);
                insertAiIncident(connection, sourceIncidentId, now);
                insertAiControlFixture(connection, sourceIncidentId, containmentId, evidenceId, alertId,
                        findingId, actorId, now);
                insertBehaviorWindow(connection, behaviorId, actorId, now);
                insertRawEvent(connection, "rehearsal-event-" + suffix.substring(0, 20), now);
                Map<String, Long> archivedCounts = archiveCounts(connection);
                createArchiveReceipt(connection, backupSha, suffix, archivedCounts, now);
                long aiIncidentCountBefore = count(connection,
                        "SELECT COUNT(*) FROM siem_incidents WHERE origin='UEBA' OR detector_model_version IS NOT NULL "
                                + "OR incident_nature='ACCOUNT_BEHAVIOR_ANOMALY' OR id='" + sourceIncidentId + "'");
                require(aiIncidentCountBefore >= 1, "The rehearsal AI fixture must be visible to V43");
                long rawEventsBefore = count(connection, "SELECT COUNT(*) FROM siem_security_events");

                Map<String, TableSnapshot> before = snapshot(connection, sourceTables);
                Instant migrationStarted = Instant.now();
                stage = "CURRENT_FLYWAY_MIGRATE_V43";
                int migrated = flyway.migrate().migrationsExecuted;
                require(migrated == 1, "V43 must execute exactly once");
                require("43".equals(flyway.info().current().getVersion().getVersion()), "Target is not schema 43");
                flyway.validate();

                stage = "DATA_AND_SCHEMA_VERIFICATION";
                Set<String> targetTables = tables(connection);
                for (String removed : REMOVED_TABLES) require(!targetTables.contains(removed), "AI table remains: " + removed);
                for (String source : sourceTables) {
                    if (!REMOVED_TABLES.contains(source)) require(targetTables.contains(source), "Unrelated table missing: " + source);
                }
                require(targetTables.contains("siem_ai_archive_receipts"), "Archive receipt audit table missing");
                verifyColumns(connection);
                verifyUnchangedTables(connection, sourceTables, before);

                require(count(connection, "SELECT COUNT(*) FROM siem_incidents WHERE origin='UEBA' "
                        + "OR detector_model_version IS NOT NULL OR incident_nature='ACCOUNT_BEHAVIOR_ANOMALY'") == 0,
                        "AI incidents remain after V43");
                String bridgeId = scalar(connection, "SELECT incident_id FROM siem_containment_actions WHERE id='" + containmentId + "'");
                require(bridgeId != null && bridgeId.startsWith("sc-"), "Containment was not reparented to its manual bridge");
                verifyBridge(connection, bridgeId, sourceIncidentId, containmentId, evidenceId, alertId,
                        findingId, actorId);
                require(count(connection, "SELECT COUNT(*) FROM tbl_nguoi_dung WHERE id='" + actorId
                        + "' AND role='SOC' AND auth_version=1") == 1, "SOC alias did not canonicalize and bump auth version");
                require(count(connection, "SELECT COUNT(*) FROM siem_security_events") == rawEventsBefore,
                        "Raw server security events were deleted");
                require(scalar(connection, "SELECT session_pseudonym FROM siem_security_events WHERE id='rehearsal-event-"
                        + suffix.substring(0, 20) + "'").equals("session-hash-kept"), "Session evidence was not retained");
                require(count(connection, "SELECT COUNT(*) FROM siem_auth_correlation_policy WHERE id=1 "
                        + "AND definition_version='AUTH_INVESTIGATION_V2'") == 1, "Deterministic auth rule version not advanced");
                require(count(connection, "SELECT COUNT(*) FROM siem_ai_archive_receipts WHERE consumed_at IS NOT NULL") == 1,
                        "Archive receipt was not consumed");
                long historyAfter = count(connection, "SELECT COUNT(*) FROM flyway_schema_history");
                require(historyAfter == historyRows + 1, "Flyway history should add exactly V43");
                long secondRun = flyway.migrate().migrationsExecuted;
                require(secondRun == 0, "Second Flyway migrate must be a no-op");
                flyway.validate();
                require(count(connection, "SELECT COUNT(*) FROM siem_security_events") == rawEventsBefore,
                        "Idempotent check changed raw evidence");

                evidence.put("passed", true);
                evidence.put("source_schema", "42");
                evidence.put("target_schema", "43");
                evidence.put("migrations_executed", migrated);
                evidence.put("second_migrate_executed", secondRun);
                evidence.put("source_table_count", sourceTables.size());
                evidence.put("target_table_count", targetTables.size());
                evidence.put("ai_tables_removed", REMOVED_TABLES.size());
                evidence.put("source_ai_incidents_archived", aiIncidentCountBefore);
                evidence.put("manual_control_bridge_count", count(connection,
                        "SELECT COUNT(*) FROM siem_incidents WHERE rule_id='SOC_CONTROL_REVIEW' AND origin='MANUAL'"));
                evidence.put("raw_security_events_preserved", rawEventsBefore);
                evidence.put("soc_role_auth_version_bumped", true);
                evidence.put("archive_sha_bound_to_receipt", backupSha);
                evidence.put("migration_started_at", migrationStarted.toString());
            }
        } catch (Exception failure) {
            evidence.put("failure_class", failure.getClass().getSimpleName());
            if (failure instanceof CheckFailure) evidence.put("failed_check", failure.getMessage());
        }
        evidence.put("stage", stage);
        Files.writeString(output, JSON.writerWithDefaultPrettyPrinter().writeValueAsString(evidence));
        if (!Boolean.TRUE.equals(evidence.get("passed"))) {
            System.err.println("Disposable schema-42 migration rehearsal failed at " + stage + "; private details omitted");
            System.exit(1);
        }
    }

    static void insertSocUser(Connection c, String id, String username) throws Exception {
        try (PreparedStatement p = c.prepareStatement("INSERT INTO tbl_nguoi_dung "
                + "(id,username,password,role,ho_ten,auth_version) VALUES (?,?,?,?,?,0)")) {
            p.setString(1, id); p.setString(2, username); p.setString(3, "disposable-hash");
            p.setString(4, "SOC L1"); p.setString(5, "Disposable SOC rehearsal"); p.executeUpdate();
        }
    }

    static void insertAiIncident(Connection c, String id, LocalDateTime now) throws Exception {
        try (PreparedStatement p = c.prepareStatement("INSERT INTO siem_incidents "
                + "(id,grouping_key,service_id,rule_id,source_ip,bucket_start,title,source_severity,score,severity,"
                + "classification,classification_reason,missing_data,status,conclusion,assignee_user_id,"
                + "manual_investigate_override,alert_count,distinct_rule_count,first_seen,last_seen,ngay_tao,updated_at,"
                + "version,queue_tier,origin,target_user_id,detector_model_version,incident_nature) "
                + "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")) {
            int i = 1;
            p.setString(i++, id); p.setString(i++, "rehearsal-ai-group:" + id); p.setString(i++, "flare");
            p.setString(i++, "UEBA_ACCOUNT_BEHAVIOR"); p.setString(i++, "203.0.113.10"); p.setObject(i++, now);
            p.setString(i++, "Disposable legacy model incident"); p.setString(i++, "HIGH"); p.setInt(i++, 95);
            p.setString(i++, "HIGH"); p.setString(i++, "INVESTIGATE"); p.setString(i++, "Disposable rehearsal row");
            p.setBoolean(i++, false); p.setString(i++, "IN_PROGRESS"); p.setString(i++, "UNREVIEWED");
            p.setNull(i++, java.sql.Types.VARCHAR); p.setBoolean(i++, false); p.setInt(i++, 0); p.setInt(i++, 0);
            p.setObject(i++, now); p.setObject(i++, now); p.setObject(i++, now); p.setObject(i++, now);
            p.setLong(i++, 0); p.setString(i++, "L1"); p.setString(i++, "UEBA");
            p.setString(i++, "rehearsal-customer"); p.setString(i++, "legacy-model-v1");
            p.setString(i, "ACCOUNT_BEHAVIOR_ANOMALY"); p.executeUpdate();
        }
    }

    static void insertAiControlFixture(Connection c, String incident, String action,
            String evidence, String alert, String finding, String actor, LocalDateTime now) throws Exception {
        try (PreparedStatement p = c.prepareStatement("INSERT INTO siem_containment_actions "
                + "(id,request_id,incident_id,target_user_id,actor_user_id,reason,duration_type,expires_at,status,created_at) "
                + "VALUES (?,?,?,?,?,?,?,?,?,?)")) {
            p.setString(1, action); p.setString(2, "rehearsal-request-" + action); p.setString(3, incident);
            p.setString(4, "rehearsal-customer"); p.setString(5, actor); p.setString(6, "Disposable approved isolation");
            p.setString(7, "TEMPORARY"); p.setObject(8, now.plusHours(1)); p.setString(9, "APPLIED");
            p.setObject(10, now); p.executeUpdate();
        }
        try (PreparedStatement p = c.prepareStatement("INSERT INTO siem_evidence_refs "
                + "(incident_id,elastic_index,elastic_id,trace_id,created_at) VALUES (?,?,?,?,?)")) {
            p.setString(1, incident); p.setString(2, "logs-flare.rehearsal"); p.setString(3, evidence);
            p.setString(4, "trace-rehearsal"); p.setObject(5, now); p.executeUpdate();
        }
        try (PreparedStatement p = c.prepareStatement("INSERT INTO siem_alert_refs "
                + "(id,elastic_alert_id,elastic_index,incident_id,rule_id,service_id,source_ip,source_severity,event_timestamp,ngay_tao) "
                + "VALUES (?,?,?,?,?,?,?,?,?,?)")) {
            p.setString(1, alert); p.setString(2, "alert-" + alert); p.setString(3, "alerts-rehearsal");
            p.setString(4, incident); p.setString(5, "AUTH_BRUTE_TARGET"); p.setString(6, "flare");
            p.setString(7, "203.0.113.10"); p.setString(8, "HIGH"); p.setObject(9, now); p.setObject(10, now); p.executeUpdate();
        }
        try (PreparedStatement p = c.prepareStatement("INSERT INTO siem_auth_findings "
                + "(id,grouping_hash,rule_id,policy_version,first_seen,last_seen,incident_id,severity,evidence_count) "
                + "VALUES (?,?,?,?,?,?,?,?,?)")) {
            p.setString(1, finding); p.setString(2, "a".repeat(64)); p.setString(3, "AUTH_LOGIN_SENSITIVE_CHAIN");
            p.setLong(4, 1); p.setObject(5, now); p.setObject(6, now); p.setString(7, incident);
            p.setString(8, "HIGH"); p.setInt(9, 1); p.executeUpdate();
        }
        try (PreparedStatement p = c.prepareStatement("INSERT INTO siem_incident_history "
                + "(id,incident_id,actor_user_id,action,previous_value,new_value,detail,ngay_tao) "
                + "VALUES (?,?,?,?,?,?,?,?)")) {
            p.setString(1, "rehearsal-history-" + actor); p.setString(2, incident); p.setString(3, actor);
            p.setString(4, "ACCOUNT_ISOLATED"); p.setString(5, "NOT_ISOLATED"); p.setString(6, "ISOLATED");
            p.setString(7, "Disposable approved isolation"); p.setObject(8, now); p.executeUpdate();
        }
    }

    static void insertRawEvent(Connection c, String id, LocalDateTime now) throws Exception {
        try (PreparedStatement p = c.prepareStatement("INSERT INTO siem_security_events "
                + "(id,event_timestamp,event_type,action,outcome,session_pseudonym,session_issued_at,ngay_tao) "
                + "VALUES (?,?,?,?,?,?,?,?)")) {
            p.setString(1, id); p.setObject(2, now); p.setString(3, "AUTH"); p.setString(4, "LOGIN");
            p.setString(5, "SUCCESS"); p.setString(6, "session-hash-kept"); p.setObject(7, now.minusMinutes(1));
            p.setObject(8, now); p.executeUpdate();
        }
    }

    static void insertBehaviorWindow(Connection c, String id, String accountId, LocalDateTime now) throws Exception {
        try (PreparedStatement p = c.prepareStatement("INSERT INTO siem_account_behavior_windows "
                + "(id,account_id,window_start,window_end,feature_schema_version,event_count,request_count,"
                + "http_4xx_count,http_5xx_count,failed_login_count,successful_login_count,sensitive_action_count,"
                + "distinct_route_group_count,distinct_source_ip_count,new_ip_flag,new_user_agent_flag,"
                + "unusual_hour_flag,baseline_established,ngay_tao,updated_at,version) "
                + "VALUES (?,?,?,?,1,1,1,0,0,0,1,0,1,1,FALSE,FALSE,FALSE,FALSE,?,?,0)")) {
            p.setString(1, id); p.setString(2, accountId); p.setObject(3, now.minusMinutes(15));
            p.setObject(4, now); p.setObject(5, now); p.setObject(6, now); p.executeUpdate();
        }
    }

    static Map<String, Long> archiveCounts(Connection c) throws Exception {
        Map<String, Long> result = new TreeMap<>();
        result.put("ai_incident_count", count(c, "SELECT COUNT(*) FROM siem_incidents WHERE origin='UEBA' "
                + "OR detector_model_version IS NOT NULL OR incident_nature='ACCOUNT_BEHAVIOR_ANOMALY' "
                + "OR id IN (SELECT incident_id FROM siem_postlogin_decisions WHERE incident_id IS NOT NULL)"));
        for (String table : AI_TABLES) result.put(table, count(c, "SELECT COUNT(*) FROM `" + table + "`"));
        return result;
    }

    static void createArchiveReceipt(Connection c, String sha, String suffix,
            Map<String, Long> counts, LocalDateTime now) throws Exception {
        String sql = "CREATE TABLE IF NOT EXISTS siem_ai_archive_receipts ("
                + "id CHAR(36) NOT NULL PRIMARY KEY,archive_sha256 CHAR(64) NOT NULL,"
                + "archive_file_name VARCHAR(180) NOT NULL,source_schema_version INT NOT NULL,"
                + "table_counts_json JSON NOT NULL,archived_at DATETIME(6) NOT NULL,consumed_at DATETIME(6) NULL,"
                + "INDEX idx_ai_archive_receipt_gate (source_schema_version,consumed_at,archived_at),"
                + "CONSTRAINT ck_ai_archive_source_schema CHECK (source_schema_version=42),"
                + "CONSTRAINT ck_ai_archive_sha_length CHECK (CHAR_LENGTH(archive_sha256)=64)) ENGINE=InnoDB";
        try (Statement s = c.createStatement()) { s.execute(sql); }
        String id = UUID.randomUUID().toString();
        try (PreparedStatement p = c.prepareStatement("INSERT INTO siem_ai_archive_receipts "
                + "(id,archive_sha256,archive_file_name,source_schema_version,table_counts_json,archived_at) "
                + "VALUES (?,?,?,42,CAST(? AS JSON),?)")) {
            p.setString(1, id); p.setString(2, sha); p.setString(3, "local-rehearsal-" + suffix + ".sql.gz");
            p.setString(4, JSON.writeValueAsString(counts)); p.setObject(5, now); p.executeUpdate();
        }
    }

    private static void verifyBridge(Connection c, String bridge, String oldIncident, String action,
            String evidence, String alert, String finding, String actor) throws Exception {
        require(count(c, "SELECT COUNT(*) FROM siem_incidents WHERE id='" + bridge
                + "' AND origin='MANUAL' AND rule_id='SOC_CONTROL_REVIEW'") == 1,
                "A clean MANUAL control bridge must exist");
        require(count(c, "SELECT COUNT(*) FROM siem_containment_actions WHERE id='" + action
                + "' AND incident_id='" + bridge + "' AND status='APPLIED'") == 1,
                "Approved containment must stay applied and move to the bridge");
        require(count(c, "SELECT COUNT(*) FROM siem_evidence_refs WHERE incident_id='" + bridge
                + "' AND elastic_id='" + evidence + "'") == 1, "Evidence ref was not preserved");
        require(count(c, "SELECT COUNT(*) FROM siem_alert_refs WHERE incident_id='" + bridge
                + "' AND id='" + alert + "'") == 1, "Alert ref was not preserved");
        require(count(c, "SELECT COUNT(*) FROM siem_auth_findings WHERE incident_id='" + bridge
                + "' AND id='" + finding + "'") == 1, "Auth finding was not preserved");
        require(count(c, "SELECT COUNT(*) FROM siem_incident_history WHERE incident_id='" + bridge
                + "' AND action IN ('ACCOUNT_ISOLATED','SOC_CONTROL_REPARENTED')") == 2,
                "Operator control and reparent audit history were not retained");
        require(count(c, "SELECT COUNT(*) FROM siem_incidents WHERE id='" + oldIncident + "'") == 0,
                "Old AI incident remains");
    }

    private record TableSnapshot(Map<String, String> columns, long rows, String digest) { }

    private static Map<String, TableSnapshot> snapshot(Connection c, Set<String> sourceTables) throws Exception {
        Map<String, TableSnapshot> result = new TreeMap<>();
        for (String table : sourceTables) {
            Map<String, String> cols = columns(c, table);
            result.put(table, new TableSnapshot(cols, count(c, "SELECT COUNT(*) FROM " + quote(table)),
                    rowDigest(c, table, cols.keySet())));
        }
        return result;
    }

    private static void verifyUnchangedTables(Connection c, Set<String> sourceTables,
            Map<String, TableSnapshot> before) throws Exception {
        for (String table : sourceTables) {
            if (REMOVED_TABLES.contains(table) || CHANGED_TABLES.contains(table)) continue;
            TableSnapshot expected = before.get(table);
            Map<String, String> actualColumns = columns(c, table);
            require(actualColumns.equals(expected.columns()), "Unrelated table schema changed: " + table);
            require(count(c, "SELECT COUNT(*) FROM " + quote(table)) == expected.rows(),
                    "Unrelated table row count changed: " + table);
            require(rowDigest(c, table, actualColumns.keySet()).equals(expected.digest()),
                    "Unrelated table data changed: " + table);
        }
    }

    private static void verifyColumns(Connection c) throws Exception {
        for (var entry : REMOVED_COLUMNS.entrySet()) {
            Set<String> names = columns(c, entry.getKey()).keySet();
            for (String removed : entry.getValue()) require(!names.contains(removed),
                    "Removed legacy column remains: " + entry.getKey() + "." + removed);
        }
        Map<String, String> events = columns(c, "siem_security_events");
        require(events.containsKey("session_pseudonym") && events.containsKey("session_issued_at"),
                "Required session context evidence was removed");
    }

    private static Map<String, String> columns(Connection c, String table) throws Exception {
        Map<String, String> result = new TreeMap<>();
        try (PreparedStatement p = c.prepareStatement("SELECT COLUMN_NAME,COLUMN_TYPE,IS_NULLABLE,COLUMN_DEFAULT,"
                + "CHARACTER_SET_NAME,COLLATION_NAME,EXTRA FROM information_schema.columns "
                + "WHERE table_schema=DATABASE() AND table_name=? ORDER BY ORDINAL_POSITION")) {
            p.setString(1, table);
            try (ResultSet r = p.executeQuery()) {
                while (r.next()) {
                    List<String> definition = new ArrayList<>();
                    for (int i = 2; i <= 7; i++) definition.add(r.getString(i));
                    result.put(r.getString(1), JSON.writeValueAsString(definition));
                }
            }
        }
        return result;
    }

    private static Set<String> tables(Connection c) throws Exception {
        return strings(c, "SELECT TABLE_NAME FROM information_schema.tables WHERE table_schema=DATABASE() AND TABLE_TYPE='BASE TABLE'");
    }

    private static Set<String> strings(Connection c, String sql) throws Exception {
        Set<String> result = new TreeSet<>();
        try (Statement s = c.createStatement(); ResultSet r = s.executeQuery(sql)) {
            while (r.next()) result.add(r.getString(1));
        }
        return result;
    }

    private static long count(Connection c, String sql) throws Exception {
        try (Statement s = c.createStatement(); ResultSet r = s.executeQuery(sql)) {
            require(r.next(), "Count result required"); return r.getLong(1);
        }
    }

    private static String scalar(Connection c, String sql) throws Exception {
        try (Statement s = c.createStatement(); ResultSet r = s.executeQuery(sql)) {
            return r.next() ? r.getString(1) : null;
        }
    }

    private static String rowDigest(Connection c, String table, Set<String> columns) throws Exception {
        List<String> names = new ArrayList<>(columns), hashes = new ArrayList<>();
        String select = String.join(",", names.stream().map(AwsBackupUpgradeRehearsal::quote).toList());
        try (Statement s = c.createStatement(); ResultSet r = s.executeQuery("SELECT " + select + " FROM " + quote(table))) {
            while (r.next()) {
                MessageDigest digest = MessageDigest.getInstance("SHA-256");
                for (String name : names) {
                    byte[] value = r.getBytes(name);
                    digest.update(ByteBuffer.allocate(4).putInt(value == null ? -1 : value.length).array());
                    if (value != null) digest.update(value);
                }
                hashes.add(HexFormat.of().formatHex(digest.digest()));
            }
        }
        hashes.sort(String::compareTo);
        return hash(String.join("\n", hashes));
    }

    private static String quote(String value) {
        require(value.matches("[A-Za-z0-9_]+"), "Unsafe SQL identifier"); return "`" + value + "`";
    }

    private static String hash(String value) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
    }

    private static void require(boolean condition, String message) {
        if (!condition) throw new CheckFailure(message);
    }

    private static final class CheckFailure extends IllegalStateException {
        private CheckFailure(String message) { super(message); }
    }
}
