package com.flarefitness.backend.service.siem;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.flarefitness.backend.exception.*;
import com.flarefitness.backend.repository.siem.SiemIncidentRepository;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.*;
import java.util.*;

/**
 * Bounded immutable server-authored evidence. Raw credentials, bodies and arbitrary log fields
 * never enter snapshots.
 */
@Service
public class SiemV2EvidenceService {
    private final JdbcTemplate jdbc;
    private final ObjectMapper json;
    private final SiemIncidentRepository incidents;

    public SiemV2EvidenceService(
            JdbcTemplate jdbc, ObjectMapper json, SiemIncidentRepository incidents) {
        this.jdbc = jdbc;
        this.json = json;
        this.incidents = incidents;
    }

    @Transactional
    public void alert(String incident, SiemElasticGateway.ElasticAlert alert) {
        var truncated = new java.util.concurrent.atomic.AtomicBoolean();
        Map<String, Object> value = new TreeMap<>();
        value.put("alert_id", clip(alert.id(), 255, truncated));
        value.put("index", clip(alert.index(), 255, truncated));
        value.put("detected_at", clip(alert.timestamp(), 255, truncated));
        value.put("rule_id", clip(alert.ruleId(), 255, truncated));
        value.put("service_id", clip(alert.serviceId(), 255, truncated));
        value.put(
                "source_ips",
                alert.sourceIps().stream().limit(50).map(ip -> clip(ip, 45, truncated)).toList());
        if (alert.sourceIps().size() > 50) truncated.set(true);
        value.put("severity", clip(alert.severity(), 32, truncated));
        var detection = new TreeMap<String, Object>();
        if (alert.detectionContext() != null)
            for (String field :
                    List.of(
                            "revision",
                            "type",
                            "window",
                            "interval",
                            "threshold",
                            "observed_count",
                            "source_event_at", "source_event_id", "source_document_id", "source_index")) {
                Object raw = alert.detectionContext().get(field);
                if (raw instanceof String || raw instanceof Number || raw instanceof Boolean)
                    detection.put(field, clip(raw.toString(), 255, truncated));
            }
        value.put("detection", detection);
        String source = alert.id();
        if (source.length() > 255)
            try {
                source =
                        "alert-"
                                + HexFormat.of()
                                        .formatHex(
                                                MessageDigest.getInstance("SHA-256")
                                                        .digest(
                                                                source.getBytes(
                                                                        StandardCharsets.UTF_8)));
            } catch (Exception impossible) {
                throw new IllegalStateException(impossible);
            }
        save(incident, "ALERT", source, value, "AVAILABLE", truncated.get());
    }

    private String clip(
            String value, int limit, java.util.concurrent.atomic.AtomicBoolean truncated) {
        if (value == null) return null;
        if (value.length() <= limit) return value;
        truncated.set(true);
        return value.substring(0, limit);
    }

    @Transactional
    public void pin(String incident, String eventId) {
        if (eventId == null) return;
        // Lock before pinning so a concurrent purge cannot remove the selected row between reading
        // and pinning.
        var rows =
                jdbc.query(
                        "SELECT"
                            + " id,event_timestamp,event_type,action,outcome,actor_user_id,actor_username,source_ip,route_group,http_status,source_session_id,source_identity_kind,auth_request_id,trace_id,otel_trace_id,otel_span_id"
                            + " FROM siem_security_events WHERE id=? FOR UPDATE",
                        (r, n) -> {
                            Map<String, Object> row = new TreeMap<>();
                            for (String field :
                                    List.of(
                                            "id",
                                            "event_type",
                                            "action",
                                            "outcome",
                                            "actor_user_id",
                                            "actor_username",
                                            "source_ip",
                                            "route_group", "source_session_id", "source_identity_kind", "auth_request_id", "trace_id", "otel_trace_id", "otel_span_id")) row.put(field, r.getString(field));
                            row.put(
                                    "event_timestamp",
                                    r.getObject("event_timestamp", LocalDateTime.class));
                            row.put("http_status", r.getObject("http_status"));
                            return row;
                        },
                        eventId);
        if (rows.isEmpty())
            throw new ConflictException(
                    "Verified evidence expired; refresh the incident before responding.");
        jdbc.update(
                "INSERT IGNORE INTO siem_evidence_pins(incident_id,event_id,created_at) VALUES"
                        + " (?,?,?)",
                incident,
                eventId,
                LocalDateTime.now(ZoneOffset.UTC));
        save(incident, "SECURITY_EVENT", eventId, rows.getFirst(), "AVAILABLE", false);
    }

    private void save(
            String incident,
            String kind,
            String source,
            Object value,
            String status,
            boolean truncated) {
        try {
            String content = json.writeValueAsString(canonical(json.valueToTree(value)));
            byte[] bytes = content.getBytes(StandardCharsets.UTF_8);
            if (bytes.length > 32768)
                throw new BadRequestException("Evidence snapshot exceeds 32 KiB.");
            String hash =
                    HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
            jdbc.update(
                    "INSERT IGNORE INTO"
                        + " siem_evidence_snapshots(id,incident_id,source_kind,source_id,content_json,checksum,captured_at,source_status,truncated)"
                        + " VALUES (?,?,?,?,?,?,?,?,?)",
                    "snapshot-" + UUID.randomUUID(),
                    incident,
                    kind,
                    source,
                    content,
                    hash,
                    LocalDateTime.now(ZoneOffset.UTC),
                    status,
                    truncated);
        } catch (org.springframework.dao.DataAccessException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalStateException("Cannot retain evidence snapshot", e);
        }
    }

    private Object canonical(com.fasterxml.jackson.databind.JsonNode n) {
        if (n.isObject()) {
            Map<String, Object> m = new TreeMap<>();
            n.fields().forEachRemaining(e -> m.put(e.getKey(), canonical(e.getValue())));
            return m;
        }
        if (n.isArray()) {
            List<Object> a = new ArrayList<>();
            n.forEach(v -> a.add(canonical(v)));
            return a;
        }
        return json.convertValue(n, Object.class);
    }

    @Transactional
    public void responseAccount(String incident, String account, String event) {
        if (event != null) {
            pin(incident, event);
            return;
        }
        var references =
                jdbc.queryForList(
                        "SELECT elastic_index,elastic_id FROM siem_evidence_refs WHERE"
                                + " incident_id=? ORDER BY elastic_index,elastic_id LIMIT 25",
                        incident);
        save(
                incident,
                "RESPONSE_ACCOUNT",
                account,
                Map.of(
                        "account_id",
                        account,
                        "references",
                        references,
                        "proof_kind",
                        "SERVER_VALIDATED_RESPONSE_TARGET"),
                "REFERENCE_ONLY",
                references.size() == 25);
    }

    public record Snapshot(
            String id,
            String kind,
            String sourceId,
            com.fasterxml.jackson.databind.JsonNode content,
            String checksum,
            LocalDateTime capturedAt,
            String sourceStatus,
            boolean truncated) {}

    @Transactional(readOnly = true)
    public List<Snapshot> list(String id) {
        if (!incidents.existsById(id)) throw new ResourceNotFoundException("Incident not found.");
        var found =
                jdbc.query(
                        "SELECT * FROM siem_evidence_snapshots WHERE incident_id=? ORDER BY"
                                + " captured_at DESC,id LIMIT 100",
                        (r, n) -> {
                            try {
                                return new Snapshot(
                                        r.getString("id"),
                                        r.getString("source_kind"),
                                        r.getString("source_id"),
                                        json.readTree(r.getString("content_json")),
                                        r.getString("checksum"),
                                        r.getObject("captured_at", LocalDateTime.class),
                                        r.getString("source_status"),
                                        r.getBoolean("truncated"));
                            } catch (Exception e) {
                                throw new IllegalStateException("Invalid retained evidence", e);
                            }
                        },
                        id);
        var bounded = new ArrayList<Snapshot>();
        int bytes = 0;
        for (var snapshot : found) {
            try {
                String encoded = json.writeValueAsString(canonical(snapshot.content()));
                bytes += encoded.getBytes(StandardCharsets.UTF_8).length;
                if (bytes > 1024 * 1024) break;
                String actual =
                        HexFormat.of()
                                .formatHex(
                                        MessageDigest.getInstance("SHA-256")
                                                .digest(encoded.getBytes(StandardCharsets.UTF_8)));
                if (!actual.equals(snapshot.checksum()))
                    throw new IllegalStateException("Retained evidence integrity mismatch.");
                bounded.add(snapshot);
            } catch (java.io.IOException | java.security.NoSuchAlgorithmException e) {
                throw new IllegalStateException("Cannot verify retained evidence.", e);
            }
        }
        return List.copyOf(bounded);
    }
}
