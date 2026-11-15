package com.flarefitness.backend.service.siem;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.*;
import java.util.*;

/**
 * A gateway denial bypasses Spring; only a fresh durable nonce-correlated gateway event is proof.
 */
@Service
public class SocGatewayBlockObservation {
    private final JdbcTemplate jdbc;
    private final SocChangeFeed changes;

    public SocGatewayBlockObservation(JdbcTemplate jdbc, SocChangeFeed changes) {
        this.jdbc = jdbc;
        this.changes = changes;
    }

    @Transactional
    public void observe(SiemElasticGateway.PreventionEvent event) {
        String hash = event.challengeHash();
        if (hash == null
                || !hash.matches("[0-9a-f]{64}")
                || !"IP_BLOCK".equals(event.type())
                || !"DENY".equals(event.action())
                || !"LIVE_GATEWAY".equals(event.provenance())
                || event.policyVersion() < 1) return;
        var now = LocalDateTime.now(ZoneOffset.UTC);
        if (event.occurredAt().isBefore(now.minusMinutes(2))
                || event.occurredAt().isAfter(now.plusSeconds(30))) return;
        var matches =
                SocUtcRows.query(
                        jdbc,
                        "SELECT c.*,r.automation_session_id,r.response_request_id,r.state AS"
                            + " run_state,r.deadline_at,r.scenario FROM soc_validation_challenges c"
                            + " JOIN soc_validation_runs r ON r.id=c.run_id WHERE c.nonce_hash=?"
                            + " AND r.scenario='AUTO_IP_BLOCK' AND c.kind='AFTER_RESPONSE'",
                        hash);
        if (matches.size() != 1) return;
        var c = matches.getFirst();
        if (c.get("consumed_at") != null
                || !Set.of("WAITING", "RUNNING").contains(c.get("run_state"))
                || !SocValidationService.at(c, "expires_at").isAfter(now)
                || !SocValidationService.at(c, "deadline_at").isAfter(now)
                || event.occurredAt().isBefore(SocValidationService.at(c, "created_at"))) return;
        var d =
                SocUtcRows.query(
                        jdbc,
                        "SELECT d.id FROM soc_automation_decisions d JOIN siem_ip_blocks b ON"
                            + " b.id=d.block_id WHERE d.id=? AND d.session_id=? AND"
                            + " d.action='BLOCK_IP' AND d.state='ACKNOWLEDGED' AND d.target=? AND"
                            + " d.policy_version<=? AND d.expires_at>? AND b.revoked_at IS NULL AND"
                            + " EXISTS (SELECT 1 FROM siem_prevention_policies p WHERE p.version=?"
                            + " AND p.acknowledged_at IS NOT NULL)",
                        c.get("response_request_id"),
                        c.get("automation_session_id"),
                        event.sourceIp(),
                        event.policyVersion(),
                        event.occurredAt(),
                        event.policyVersion());
        if (d.size() != 1) return;
        var baseline =
                SocUtcRows.query(
                        jdbc,
                        "SELECT user_id,session_id,auth_version FROM soc_validation_observations"
                            + " WHERE run_id=? AND kind='BASELINE' AND context_label=? AND"
                            + " proof_code='ACCEPTED'",
                        c.get("run_id"),
                        c.get("context_label"));
        if (baseline.size() != 1) return;
        var before = baseline.getFirst();
        int changed =
                jdbc.update(
                        "UPDATE soc_validation_challenges SET consumed_at=? WHERE id=? AND"
                            + " consumed_at IS NULL AND expires_at>?",
                        now,
                        c.get("id"),
                        now);
        if (changed != 1) return;
        jdbc.update(
                "INSERT INTO"
                    + " soc_validation_observations(challenge_id,run_id,kind,context_label,user_id,session_id,auth_version,http_status,proof_code,response_request_id,observed_at,observed_request_id)"
                    + " VALUES"
                    + " (?,?,'AFTER_RESPONSE',?,?,?,?,403,'GATEWAY_IP_BLOCK_CONFIRMED',?,?,?)",
                c.get("id"),
                c.get("run_id"),
                c.get("context_label"),
                before.get("user_id"),
                before.get("session_id"),
                before.get("auth_version"),
                d.getFirst().get("id"),
                event.occurredAt(),
                event.traceId());
        changes.record("VALIDATION", c.get("run_id").toString(), 0);
    }
}
