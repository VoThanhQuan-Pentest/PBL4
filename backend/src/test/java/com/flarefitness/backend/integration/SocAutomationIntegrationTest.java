package com.flarefitness.backend.integration;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;

import com.fasterxml.jackson.databind.*;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.flarefitness.backend.entity.User;
import com.flarefitness.backend.security.*;
import com.flarefitness.backend.service.siem.*;

import org.junit.jupiter.api.*;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.*;
import java.util.*;

@SpringBootTest(
        properties = {
            "soc.automation.enabled=true",
            "soc.automation.initial-delay-ms=600000",
            "siem.prevention.protected-ips=1.1.1.1"
        })
class SocAutomationIntegrationTest extends ContainerizedIntegrationTest {
    @Autowired org.springframework.jdbc.core.JdbcTemplate jdbc;
    @Autowired SocAutomationService automation;
    @Autowired SiemAccountContextService accountContexts;
    @Autowired SocRuleService rules;
    @Autowired PlatformTransactionManager manager;
    @Autowired ObjectMapper json;
    @MockitoBean SocRulePublisher publisher;
    @MockitoBean SocResourceReadiness resources;
    @MockitoBean SocAutomationEvidence evidence;
    @MockitoBean SiemAuthTelemetry telemetry;
    UsernamePasswordAuthenticationToken operator;

    @BeforeEach
    void setup() {
        var user = new User();
        user.setId("automation-soc");
        user.setUsername("automation_soc");
        user.setRole("SOC");
        var principal = new CurrentUserPrincipal(user);
        operator =
                new UsernamePasswordAuthenticationToken(
                        principal, null, principal.getAuthorities());
        jdbc.update("DELETE FROM soc_validation_observations");
        jdbc.update("DELETE FROM soc_validation_challenges");
        jdbc.update("DELETE FROM soc_validation_runs");
        jdbc.update("DELETE FROM soc_automation_evidence");
        jdbc.update("DELETE FROM soc_automation_decisions");
        jdbc.update("DELETE FROM soc_automation_candidates");
        jdbc.update("DELETE FROM soc_automation_sessions");
        jdbc.update("DELETE FROM soc_automation_mutations");
        jdbc.update("DELETE FROM siem_ip_blocks");
        when(resources.current())
                .thenReturn(
                        new SocResourceReadiness.Readiness(
                                "READY", true, false, "web-8", Instant.now(), List.of()));
        when(publisher.enabled()).thenReturn(true);
        when(telemetry.keyId()).thenReturn("1234567890abcdef");
        for (var rule : rules.list()) {
            var def = (ObjectNode) rule.template().deepCopy();
            String rev = "test-revision-" + rule.ruleId();
            jdbc.update(
                    "INSERT INTO"
                        + " siem_rule_revisions(id,rule_id,definition_json,definition_hash,author_id,reason,request_id,created_at)"
                        + " VALUES (?,?,?,?,'automation-soc','Fixture canonical revision',?,?) ON"
                        + " DUPLICATE KEY UPDATE definition_json=VALUES(definition_json)",
                    rev,
                    rule.ruleId(),
                    def.toString(),
                    "0".repeat(64),
                    "fixture-" + rule.ruleId(),
                    LocalDateTime.now(ZoneOffset.UTC));
            jdbc.update(
                    "INSERT INTO"
                        + " siem_rule_catalog(rule_id,active_revision,active_hash,state,updated_at)"
                        + " VALUES (?,?,?,'VERIFIED',?) ON DUPLICATE KEY UPDATE"
                        + " active_revision=VALUES(active_revision),state='VERIFIED'",
                    rule.ruleId(),
                    rev,
                    "0".repeat(64),
                    LocalDateTime.now(ZoneOffset.UTC));
            def.put("revision", 1);
            when(publisher.read(rule.ruleId())).thenReturn(def);
        }
        when(publisher.read("flare-lab-high-web-heuristic"))
                .thenReturn(json.createObjectNode().put("enabled", false));
    }

    @AfterEach
    void removeAttributionFixture() {
        jdbc.update(
                "DELETE FROM siem_security_events WHERE actor_user_id IN"
                    + " ('block-exact-actor','block-neighbor-actor')");
        jdbc.update(
                "DELETE FROM tbl_nguoi_dung WHERE id IN"
                    + " ('block-exact-actor','block-neighbor-actor')");
    }

    SocAutomationService.Start start(String mode) {
        return new SocAutomationService.Start(
                UUID.randomUUID().toString(),
                mode,
                "IP_BLOCK",
                List.of("8.8.8.8"),
                "Authorized local demo fixture");
    }

    String arm(String mode) {
        return automation.start(start(mode), operator).get("id").toString();
    }

    void candidate(String activation) {
        String id = "fixture-incident";
        if (jdbc.queryForObject("SELECT COUNT(*) FROM siem_incidents WHERE id=?", Integer.class, id)
                == 0) {
            jdbc.update(
                    "INSERT INTO"
                        + " siem_incidents(id,grouping_key,service_id,rule_id,origin,incident_nature,source_severity,score,severity,classification,classification_reason,missing_data,status,conclusion,manual_investigate_override,alert_count,distinct_rule_count,first_seen,last_seen,bucket_start,ngay_tao,updated_at,title)"
                        + " VALUES"
                        + " (?,?,'flare-web','flare-lab-high-request-rate','ELASTIC','SECURITY_DETECTION','medium',47,'MEDIUM','INVESTIGATE','fixture',false,'NEW','UNREVIEWED',false,1,1,?,?,?,?,?,'Fixture"
                        + " HTTP rate')",
                    id,
                    "automation-fixture",
                    LocalDateTime.now(ZoneOffset.UTC),
                    LocalDateTime.now(ZoneOffset.UTC),
                    LocalDateTime.now(ZoneOffset.UTC),
                    LocalDateTime.now(ZoneOffset.UTC),
                    LocalDateTime.now(ZoneOffset.UTC));
        }
        var at = LocalDateTime.now(ZoneOffset.UTC);
        var alert =
                new SiemElasticGateway.ElasticAlert(
                        UUID.randomUUID().toString(),
                        ".alerts-security.alerts-flare-lab",
                        at.atOffset(ZoneOffset.UTC).toString(),
                        "flare-lab-high-request-rate",
                        "flare-web",
                        List.of("8.8.8.8"),
                        "medium",
                        "Fixture",
                        Map.of("revision", "1"));
        new TransactionTemplate(manager).executeWithoutResult(s -> automation.candidate(alert, id));
        var snapshot = json.createObjectNode().put("safe", true);
        var source =
                new SocAutomationEvidence.Source(
                        ".ds-logs-nginx.access-lab-test",
                        "source-" + UUID.randomUUID(),
                        "request-" + UUID.randomUUID(),
                        at,
                        snapshot);
        when(evidence.verify(anyString(), anyString(), any(), any(), any(), any()))
                .thenReturn(
                        new SocAutomationEvidence.Proof(
                                List.of(source), null, null, 60, "BLOCK_IP"));
    }

    @Test
    void observeIsDurableIdempotentAndNeverBlocks() {
        var request = start("OBSERVE");
        var a = automation.start(request, operator);
        assertThat(automation.start(request, operator).get("id")).isEqualTo(a.get("id"));
        candidate(a.get("id").toString());
        automation.tick();
        automation.tick();
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM siem_ip_blocks", Integer.class))
                .isZero();
        assertThat(jdbc.queryForObject("SELECT state FROM soc_automation_decisions", String.class))
                .isEqualTo("WOULD_APPLY");
        assertThat(
                        jdbc.queryForObject(
                                "SELECT COUNT(*) FROM soc_automation_evidence", Integer.class))
                .isEqualTo(1);
    }

    @Test
    void enforcePublishesAckReconcilesAndReasonedReleasePreservesManualBlock() {
        String a = arm("ENFORCE");
        candidate(a);
        automation.tick();
        var d = automation.decisions(0, 25, operator).content().getFirst();
        assertThat(d.get("state")).isEqualTo("PUBLISHED");
        assertThat(
                        accountContexts
                                .blockSources(List.of(d.get("block_id").toString()))
                                .get(d.get("block_id").toString())
                                .sourceStatus())
                .isEqualTo("NO_DIRECT_SOURCE");
        String request =
                jdbc.queryForObject(
                        "SELECT request_id FROM soc_automation_evidence WHERE decision_id=? LIMIT"
                            + " 1",
                        String.class,
                        d.get("id"));
        for (String id : List.of("block-exact-actor", "block-neighbor-actor"))
            jdbc.update(
                    "INSERT INTO tbl_nguoi_dung(id,username,password,role,ho_ten) VALUES"
                        + " (?,?,?,'CUSTOMER','Block attribution fixture') ON DUPLICATE KEY UPDATE"
                        + " username=VALUES(username)",
                    id,
                    id,
                    "not-a-real-login-hash");
        for (var entry :
                List.of(
                        Map.entry("block-exact-actor", request),
                        Map.entry("block-neighbor-actor", "unrelated-nat-request")))
            jdbc.update(
                    "INSERT INTO"
                        + " siem_security_events(id,event_timestamp,actor_user_id,source_ip,event_type,action,outcome,trace_id,source_identity_kind,ngay_tao)"
                        + " VALUES"
                        + " (?,?,?,'8.8.8.8','HTTP_REQUEST','API_REQUEST','SUCCESS',?,'AUTHENTICATED',?)",
                    UUID.randomUUID().toString(),
                    LocalDateTime.now(ZoneOffset.UTC),
                    entry.getKey(),
                    entry.getValue(),
                    LocalDateTime.now(ZoneOffset.UTC));
        var actors =
                accountContexts
                        .blockSources(List.of(d.get("block_id").toString()))
                        .get(d.get("block_id").toString());
        assertThat(actors.accounts())
                .extracting(SiemAccountContextService.Account::username)
                .containsExactly("block-exact-actor");

        assertThat(jdbc.queryForObject("SELECT source_type FROM siem_ip_blocks", String.class))
                .isEqualTo("AUTOMATIC");
        jdbc.update(
                "UPDATE siem_prevention_policies SET acknowledged_at=? WHERE version=?",
                LocalDateTime.now(ZoneOffset.UTC),
                d.get("policy_version"));
        automation.tick();
        d = automation.decisions(0, 25, operator).content().getFirst();
        assertThat(d.get("state")).isEqualTo("ACKNOWLEDGED");
        jdbc.update(
                "INSERT INTO"
                    + " siem_ip_blocks(id,ip_address,reason,source_type,started_at,expires_at,version)"
                    + " VALUES ('manual-keep','9.9.9.9','Existing independent manual"
                    + " policy','MANUAL',?,?,0)",
                LocalDateTime.now(ZoneOffset.UTC),
                LocalDateTime.now(ZoneOffset.UTC).plusMinutes(15));
        var input =
                new SocAutomationService.Mutation(
                        ((Number) d.get("version")).longValue(),
                        UUID.randomUUID().toString(),
                        "False positive: authorized demonstration");
        var released = automation.release(d.get("id").toString(), input, operator);
        assertThat(released.get("state")).isEqualTo("RELEASED");
        assertThat(released.get("cooldown_until")).isNotNull();
        assertThat(
                        jdbc.queryForObject(
                                "SELECT COUNT(*) FROM siem_ip_blocks WHERE id='manual-keep' AND"
                                        + " revoked_at IS NULL",
                                Integer.class))
                .isEqualTo(1);
        assertThat(
                        jdbc.queryForObject(
                                "SELECT status FROM siem_incidents WHERE id='fixture-incident'",
                                String.class))
                .isEqualTo("NEW");
        assertThat(automation.release(d.get("id").toString(), input, operator).get("id"))
                .isEqualTo(d.get("id"));
        candidate(a);
        automation.tick();
        assertThat(
                        jdbc.queryForObject(
                                "SELECT COUNT(*) FROM soc_automation_decisions", Integer.class))
                .isEqualTo(1);
    }

    @Test
    void excludedIpMissingFingerprintResourceAndForeignRevisionCannotArm() {
        assertThatThrownBy(
                        () ->
                                automation.start(
                                        new SocAutomationService.Start(
                                                UUID.randomUUID().toString(),
                                                "ENFORCE",
                                                "IP_BLOCK",
                                                List.of("1.1.1.1"),
                                                "Excluded management address"),
                                        operator))
                .hasMessageContaining("Protected");
        when(telemetry.keyId()).thenReturn(null);
        assertThatThrownBy(() -> arm("OBSERVE")).hasMessageContaining("fingerprint");
        when(telemetry.keyId()).thenReturn("1234567890abcdef");
        when(resources.current())
                .thenReturn(
                        new SocResourceReadiness.Readiness(
                                "UNKNOWN",
                                false,
                                true,
                                "web-8",
                                Instant.now(),
                                List.of("REPORT_MISSING")));
        assertThatThrownBy(() -> arm("ENFORCE")).hasMessage("RESOURCE_UNAVAILABLE");
    }

    @Test
    void stoppedDemoAndRuleChangesPreventResponse() {
        String id = arm("ENFORCE");
        candidate(id);
        var row = automation.session(id, operator);
        automation.stop(
                id,
                new SocAutomationService.Mutation(
                        ((Number) row.get("version")).longValue(),
                        UUID.randomUUID().toString(),
                        "Stop before execution fixture"),
                operator);
        automation.tick();
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM siem_ip_blocks", Integer.class))
                .isZero();
        String next = arm("ENFORCE");
        candidate(next);
        jdbc.update(
                "UPDATE soc_automation_candidates SET"
                    + " context_json=JSON_SET(context_json,'$.revision','2') WHERE session_id=?",
                next);
        automation.tick();
        assertThat(automation.session(next, operator).get("state")).isEqualTo("RULE_CHANGED");
    }

    @Autowired SocGatewayBlockObservation gatewayProof;

    @Test
    void gatewayProofRequiresAcknowledgedDecisionAndOneUseChallenge() {
        String activation = arm("ENFORCE");
        candidate(activation);
        automation.tick();
        var d = automation.decisions(0, 25, operator).content().getFirst();
        var at = LocalDateTime.now(ZoneOffset.UTC);
        jdbc.update(
                "UPDATE siem_prevention_policies SET acknowledged_at=? WHERE version=?",
                at,
                d.get("policy_version"));
        automation.tick();
        String run = "validation-" + UUID.randomUUID(),
                challenge = "challenge-" + UUID.randomUUID(),
                nonce = "a".repeat(64);
        jdbc.update(
                "INSERT INTO"
                    + " soc_validation_runs(id,request_id,creator_id,scenario,state,phase,user_a,user_b,created_at,deadline_at,updated_at,automation_session_id,response_request_id)"
                    + " VALUES"
                    + " (?,?,?,'AUTO_IP_BLOCK','RUNNING','AFTER_RESPONSE','fixture-a','fixture-b',?,?,?,?,?)",
                run,
                UUID.randomUUID().toString(),
                "automation-soc",
                at,
                at.plusMinutes(10),
                at,
                activation,
                d.get("id"));
        jdbc.update(
                "INSERT INTO"
                    + " soc_validation_challenges(id,run_id,request_id,kind,context_label,nonce_hash,created_at,expires_at)"
                    + " VALUES (?,?,?,'AFTER_RESPONSE','A1',?,?,?)",
                challenge,
                run,
                UUID.randomUUID().toString(),
                SocValidationNonce.hash(nonce),
                at,
                at.plusSeconds(60));
        String base = "baseline-" + UUID.randomUUID();
        jdbc.update(
                "INSERT INTO"
                    + " soc_validation_challenges(id,run_id,request_id,kind,context_label,nonce_hash,created_at,expires_at)"
                    + " VALUES (?,?,?,'BASELINE','A1',?,?,?)",
                base,
                run,
                UUID.randomUUID().toString(),
                SocValidationNonce.hash(base),
                at,
                at.plusSeconds(60));
        jdbc.update(
                "INSERT INTO"
                    + " soc_validation_observations(challenge_id,run_id,kind,context_label,user_id,session_id,auth_version,http_status,proof_code,observed_at)"
                    + " VALUES"
                    + " (?,?,'BASELINE','A1','fixture-a','source-session',0,200,'ACCEPTED',?)",
                base,
                run,
                at);
        long policy = ((Number) d.get("policy_version")).longValue();
        var invalid =
                new SiemElasticGateway.PreventionEvent(
                        "b".repeat(32),
                        "c".repeat(32),
                        "8.8.8.8",
                        "IP_BLOCK",
                        null,
                        policy,
                        "DENY",
                        1,
                        at.plusSeconds(1),
                        "UNVERIFIED",
                        SocValidationNonce.hash(nonce));
        gatewayProof.observe(invalid);
        assertThat(
                        jdbc.queryForObject(
                                "SELECT COUNT(*) FROM soc_validation_observations WHERE"
                                        + " challenge_id=?",
                                Integer.class,
                                challenge))
                .isZero();
        var valid =
                new SiemElasticGateway.PreventionEvent(
                        "b".repeat(32),
                        "c".repeat(32),
                        "8.8.8.8",
                        "IP_BLOCK",
                        null,
                        policy,
                        "DENY",
                        1,
                        at.plusSeconds(1),
                        "LIVE_GATEWAY",
                        SocValidationNonce.hash(nonce));
        gatewayProof.observe(valid);
        gatewayProof.observe(valid);
        assertThat(
                        jdbc.queryForObject(
                                "SELECT COUNT(*) FROM soc_validation_observations WHERE"
                                    + " challenge_id=? AND proof_code='GATEWAY_IP_BLOCK_CONFIRMED'",
                                Integer.class,
                                challenge))
                .isEqualTo(1);
    }

    @Test
    void freshPostExpiryEvidenceEscalatesWithoutExtendingAnActiveBan() {
        String activation = arm("ENFORCE");
        candidate(activation);
        automation.tick();
        var first = automation.decisions(0, 25, operator).content().getFirst();
        var expiry = first.get("expires_at");
        candidate(activation);
        automation.tick();
        assertThat(automation.decision(first.get("id").toString(), operator).get("expires_at"))
                .isEqualTo(expiry);
        for (int stage = 1; stage <= 2; stage++) {
            var latest = automation.decisions(0, 25, operator).content().getFirst();
            var past = LocalDateTime.now(ZoneOffset.UTC).minusSeconds(1);
            jdbc.update(
                    "UPDATE siem_ip_blocks SET expires_at=? WHERE id=?",
                    past,
                    latest.get("block_id"));
            jdbc.update(
                    "UPDATE soc_automation_decisions SET expires_at=? WHERE id=?",
                    past,
                    latest.get("id"));
            candidate(activation);
            automation.tick();
            var next = automation.decisions(0, 25, operator).content().getFirst();
            long seconds =
                    java.time.Duration.between(
                                    (LocalDateTime) next.get("created_at"),
                                    (LocalDateTime) next.get("expires_at"))
                            .getSeconds();
            assertThat(seconds).isBetween((stage == 1 ? 300L : 600L) - 1, stage == 1 ? 300L : 600L);
        }
        assertThat(
                        jdbc.queryForObject(
                                "SELECT COUNT(*) FROM soc_automation_decisions", Integer.class))
                .isEqualTo(3);
    }
}
