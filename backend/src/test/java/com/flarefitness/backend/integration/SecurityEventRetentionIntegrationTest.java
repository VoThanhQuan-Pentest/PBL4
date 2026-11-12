package com.flarefitness.backend.integration;

import static org.assertj.core.api.Assertions.assertThat;

import com.flarefitness.backend.entity.siem.*;
import com.flarefitness.backend.repository.siem.SiemIncidentRepository;
import com.flarefitness.backend.repository.siem.SiemSecurityEventRepository;
import com.flarefitness.backend.service.siem.SecurityEventRetentionWorker;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.annotation.Transactional;

@SpringBootTest
class SecurityEventRetentionIntegrationTest extends ContainerizedIntegrationTest {
    @TempDir Path directory;
    @Autowired private SiemSecurityEventRepository events;
    @Autowired private SiemIncidentRepository incidents;
    @Autowired private JdbcTemplate jdbc;

    @Test
    @Transactional
    void purgesOnlyExportedExpiredEventsWithoutOpenCaseOrPendingActionReferences() {
        LocalDateTime old = LocalDateTime.now(ZoneOffset.UTC).minusDays(40);
        String prefix = "retention-" + UUID.randomUUID().toString().substring(0, 8);
        SiemSecurityEvent exported = event(prefix + "-exported", old);
        exported.setExportedAt(old);
        SiemSecurityEvent notExported = event(prefix + "-not-exported", old);
        SiemSecurityEvent openCaseEvidence = event(prefix + "-open-case", old);
        openCaseEvidence.setExportedAt(old);
        SiemSecurityEvent closedCaseEvidence = event(prefix + "-closed-case", old);
        closedCaseEvidence.setExportedAt(old);
        SiemSecurityEvent pendingActionEvidence = event(prefix + "-pending-action", old);
        pendingActionEvidence.setExportedAt(old);
        events.saveAllAndFlush(java.util.List.of(exported, notExported, openCaseEvidence, closedCaseEvidence,
                pendingActionEvidence));

        SiemIncident open = incident(prefix + "-open-incident", old, IncidentStatus.NEW);
        SiemIncident closed = incident(prefix + "-closed-incident", old, IncidentStatus.CLOSED);
        incidents.saveAllAndFlush(java.util.List.of(open, closed));
        attachToFinding(prefix + "-open-finding", open, openCaseEvidence, old);
        attachToFinding(prefix + "-closed-finding", closed, closedCaseEvidence, old);
        LocalDateTime now = LocalDateTime.now(ZoneOffset.UTC);
        jdbc.update("INSERT INTO sensitive_action_confirmations (id,user_id,session_pseudonym,auth_version,contact_email,contact_verified_at,operation,policy_id,state,created_at,expires_at,version) VALUES (?,?,?,?,?,?,?,?,?,?,?,0)",
                "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "retention-user", "a".repeat(64), 0L, "owner@example.test", now,
                "PASSWORD_CHANGE", "sensitive-action-v1", "PENDING", now, now.plusHours(1));
        jdbc.update("UPDATE sensitive_action_confirmations SET observed_attempt_id=? WHERE id=?",
                pendingActionEvidence.getId(), "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb");

        new SecurityEventRetentionWorker(events, true, 30,
                directory.resolve("security-events.ndjson").toString()).purgeExpired();

        assertThat(count(exported.getId())).isZero();
        assertThat(count(notExported.getId())).isEqualTo(1);
        assertThat(count(openCaseEvidence.getId())).isEqualTo(1);
        assertThat(count(closedCaseEvidence.getId())).isZero();
        assertThat(count(pendingActionEvidence.getId())).isEqualTo(1);
    }

    private void attachToFinding(String findingId, SiemIncident incident, SiemSecurityEvent event, LocalDateTime at) {
        jdbc.update("INSERT INTO siem_auth_findings (id,grouping_hash,rule_id,policy_version,first_seen,last_seen,incident_id,severity,evidence_count) VALUES (?,?,?,?,?,?,?,?,?)",
                findingId, UUID.randomUUID().toString().replace("-", "") + "0".repeat(32), "AUTH_TEST", 1L,
                at, at, incident.getId(), "MEDIUM", 1);
        jdbc.update("INSERT INTO siem_auth_finding_events (finding_id,event_id,request_id) VALUES (?,?,?)",
                findingId, event.getId(), UUID.randomUUID().toString());
    }

    private SiemIncident incident(String id, LocalDateTime at, IncidentStatus status) {
        var incident = new SiemIncident();
        incident.setId(id);
        incident.setGroupingKey(id);
        incident.setOrigin(IncidentOrigin.CORRELATION);
        incident.setNature(IncidentNature.SECURITY_DETECTION);
        incident.setBucketStart(at);
        incident.setTitle("Retention integration incident");
        incident.setSourceSeverity("medium");
        incident.setScore(0);
        incident.setSeverity(IncidentSeverity.MEDIUM);
        incident.setClassification(IncidentClassification.INVESTIGATE);
        incident.setClassificationReason("Retention integration fixture");
        incident.setStatus(status);
        incident.setConclusion(IncidentConclusion.UNREVIEWED);
        incident.setFirstSeen(at);
        incident.setLastSeen(at);
        incident.setCreatedAt(at);
        incident.setUpdatedAt(at);
        return incident;
    }

    private int count(String id) {
        return jdbc.queryForObject("SELECT COUNT(*) FROM siem_security_events WHERE id=?", Integer.class, id);
    }

    private SiemSecurityEvent event(String id, LocalDateTime at) {
        var event = new SiemSecurityEvent();
        event.setId(id);
        event.setEventTimestamp(at);
        event.setEventType("HTTP_REQUEST");
        event.setAction("API_REQUEST");
        event.setOutcome("SUCCESS");
        event.setCreatedAt(at);
        return event;
    }
}
