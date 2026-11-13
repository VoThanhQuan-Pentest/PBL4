package com.flarefitness.backend.integration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.flarefitness.backend.dto.siem.SiemDtos;
import com.flarefitness.backend.entity.User;
import com.flarefitness.backend.entity.siem.*;
import com.flarefitness.backend.exception.ConflictException;
import com.flarefitness.backend.repository.UserRepository;
import com.flarefitness.backend.repository.siem.SiemIncidentHistoryRepository;
import com.flarefitness.backend.repository.siem.SiemIncidentRepository;
import com.flarefitness.backend.repository.siem.SiemResponseActionRepository;
import com.flarefitness.backend.repository.siem.SiemSecurityEventRepository;
import com.flarefitness.backend.security.CurrentUserPrincipal;
import com.flarefitness.backend.service.siem.SiemIncidentService;
import com.flarefitness.backend.service.siem.SiemContainmentService;
import com.flarefitness.backend.service.siem.SiemResponseActionService;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.transaction.annotation.Transactional;

/** 5 observed families x 10 evidence variants x 10 real persisted SOC paths.
 * Workflow correctness only: these 500 cases are NOT ML accuracy samples. */
@SpringBootTest
class SocWorkflowMatrixIntegrationTest extends ContainerizedIntegrationTest {
    @Autowired private UserRepository users;
    @Autowired private SiemIncidentRepository incidents;
    @Autowired private SiemIncidentHistoryRepository history;
    @Autowired private SiemResponseActionRepository actions;
    @Autowired private SiemIncidentService workflow;
    @Autowired private SiemResponseActionService responses;
    @Autowired private SiemContainmentService containment;
    @Autowired private SiemSecurityEventRepository securityEvents;
    @Autowired private org.springframework.jdbc.core.JdbcTemplate jdbc;

    enum Path { CLAIM, UNCLAIM, CLOSE_TP, CLOSE_FP, ADMIN_UNCLAIM, FORBIDDEN, STALE, COMPETING_CLAIM, SESSION_IDEMPOTENT, REOPEN }

    static Stream<Arguments> cases() {
        return Stream.of("request_burst", "endpoint_scan", "auth_failure_burst", "sensitive_action_burst", "http_error_burst")
                .flatMap(family -> java.util.stream.IntStream.range(0, 10).boxed()
                        .flatMap(variant -> Stream.of(Path.values()).map(path -> Arguments.of(family, variant, path))));
    }

    @ParameterizedTest(name = "{0}/evidence-{1}/{2}")
    @MethodSource("cases")
    @Transactional
    void realPersistedTransitionsPreserveActorPermissionsHistoryAndIdempotency(String family, int variant, Path path) {
        String suffix = family.substring(0, 4) + "-" + variant + "-" + path.ordinal();
        User customer = user("customer-" + suffix, "CUSTOMER");
        User soc = user("soc-" + suffix, "SOC"), other = user("other-" + suffix, "SOC");
        SiemIncident incident = incident(family, variant, suffix, customer.getId());
        incidents.saveAndFlush(incident);
        long initialVersion = incident.getVersion();
        String reason = "Owned matrix timeline/evidence variant " + variant;
        switch (path) {
            case CLAIM -> {
                var result = transition(incident, SiemDtos.TransitionAction.CLAIM, soc, null, null);
                assertThat(result.status()).isEqualTo(IncidentStatus.IN_PROGRESS);
                assertThat(result.assigneeUserId()).isEqualTo(soc.getId());
                assertActions(incident, "CLAIM");
            }
            case UNCLAIM -> {
                transition(incident, SiemDtos.TransitionAction.CLAIM, soc, null, null);
                var result = transition(incident, SiemDtos.TransitionAction.UNCLAIM, soc, reason, null);
                assertThat(result.status()).isEqualTo(IncidentStatus.NEW); assertThat(result.assigneeUserId()).isNull();
                assertActions(incident, "CLAIM", "UNCLAIM");
            }
            case CLOSE_TP, CLOSE_FP -> {
                transition(incident, SiemDtos.TransitionAction.CLAIM, soc, null, null);
                IncidentConclusion conclusion = path == Path.CLOSE_TP ? IncidentConclusion.TRUE_POSITIVE : IncidentConclusion.FALSE_POSITIVE;
                if (path == Path.CLOSE_TP) verifyNoResponseRequired(incident, soc, reason);
                var result = transition(incident, SiemDtos.TransitionAction.CLOSE, soc, reason, conclusion);
                assertThat(result.status()).isEqualTo(IncidentStatus.CLOSED); assertThat(result.conclusion()).isEqualTo(conclusion);
                assertThat(result.assigneeUserId()).isEqualTo(soc.getId());
                if (path == Path.CLOSE_TP) assertActions(incident, "CLAIM", "RESPONSE_RECOVERY_VERIFIED", "CLOSE");
                else assertActions(incident, "CLAIM", "CLOSE");
            }
            case ADMIN_UNCLAIM -> {
                User admin = user("admin-" + suffix, "ADMIN");
                transition(incident, SiemDtos.TransitionAction.CLAIM, soc, null, null);
                var result = transition(incident, SiemDtos.TransitionAction.UNCLAIM, admin, reason, null);
                assertThat(result.status()).isEqualTo(IncidentStatus.NEW); assertThat(result.assigneeUserId()).isNull();
                assertActions(incident, "CLAIM", "UNCLAIM");
            }
            case FORBIDDEN -> {
                User denied = variant % 2 == 0 ? customer : user("staff-" + suffix, "STAFF");
                assertThatThrownBy(() -> transition(incident, SiemDtos.TransitionAction.CLAIM, denied, null, null))
                        .isInstanceOf(AccessDeniedException.class);
                assertThat(incidents.findById(incident.getId()).orElseThrow().getStatus()).isEqualTo(IncidentStatus.NEW);
                assertThat(history.findTop100ByIncidentIdOrderByCreatedAtDesc(incident.getId())).isEmpty();
            }
            case STALE -> {
                transition(incident, SiemDtos.TransitionAction.CLAIM, soc, null, null);
                assertThatThrownBy(() -> workflow.transitionIncident(incident.getId(),
                        new SiemDtos.TransitionIncident(initialVersion, SiemDtos.TransitionAction.UNCLAIM, reason, null), auth(soc)))
                        .isInstanceOf(ConflictException.class);
                assertActions(incident, "CLAIM");
            }
            case COMPETING_CLAIM -> {
                transition(incident, SiemDtos.TransitionAction.CLAIM, soc, null, null);
                assertThatThrownBy(() -> transition(incident, SiemDtos.TransitionAction.CLAIM, other, null, null))
                        .isInstanceOf(ConflictException.class);
                assertThat(incidents.findById(incident.getId()).orElseThrow().getAssigneeUserId()).isEqualTo(soc.getId());
                assertActions(incident, "CLAIM");
            }
            case SESSION_IDEMPOTENT -> {
                transition(incident, SiemDtos.TransitionAction.CLAIM, soc, null, null);
                addAuthTargetEvidence(incident, customer);
                var request = new SiemDtos.RevokeSessions(incidents.findById(incident.getId()).orElseThrow().getVersion(), "matrix-request-" + suffix, reason);
                var first = responses.revokeCustomerSessions(incident.getId(), request, auth(soc));
                var again = responses.revokeCustomerSessions(incident.getId(), request, auth(soc));
                assertThat(again.id()).isEqualTo(first.id()); assertThat(first.newAuthVersion()).isEqualTo(1);
                assertThat(users.findById(customer.getId()).orElseThrow().getAuthVersion()).isEqualTo(1);
                assertThat(actions.findByRequestId(request.requestId())).isPresent();
                assertActions(incident, "CLAIM", "CUSTOMER_SESSIONS_REVOKED");
            }
            case REOPEN -> {
                transition(incident, SiemDtos.TransitionAction.CLAIM, soc, null, null);
                verifyNoResponseRequired(incident, soc, reason);
                transition(incident, SiemDtos.TransitionAction.CLOSE, soc, reason, IncidentConclusion.TRUE_POSITIVE);
                var result = transition(incident, SiemDtos.TransitionAction.REOPEN, soc, reason, null);
                assertThat(result.status()).isEqualTo(IncidentStatus.NEW); assertThat(result.assigneeUserId()).isNull();
                assertThat(result.conclusion()).isEqualTo(IncidentConclusion.UNREVIEWED);
                assertActions(incident, "CLAIM", "RESPONSE_RECOVERY_VERIFIED", "CLOSE", "REOPEN");
            }
        }
    }

    private void verifyNoResponseRequired(SiemIncident incident, User analyst, String reason) {
        long version = incidents.findById(incident.getId()).orElseThrow().getVersion();
        assertThatThrownBy(() -> transition(incident, SiemDtos.TransitionAction.CLOSE, analyst,
                reason, IncidentConclusion.TRUE_POSITIVE)).isInstanceOf(ConflictException.class);
        containment.verify(incident.getId(), new SiemContainmentService.Verification(
                java.util.UUID.randomUUID().toString(), version,
                "Workflow-only fixture has no containment action requiring recovery.", "NOT_REQUIRED", "NOT_REQUIRED"), auth(analyst));
    }

    private void addAuthTargetEvidence(SiemIncident incident,User customer){
        var at=LocalDateTime.now(ZoneOffset.UTC);String eventId=java.util.UUID.randomUUID().toString();
        String findingId="auth-finding-"+java.util.UUID.randomUUID();var event=new SiemSecurityEvent();
        event.setId(eventId);event.setAuthRequestId(java.util.UUID.randomUUID().toString());event.setEventTimestamp(at);event.setCreatedAt(at);
        event.setActorUserId(customer.getId());event.setTargetUserId(customer.getId());event.setEventType("AUTH");event.setAction("LOGIN");event.setOutcome("SUCCESS");
        securityEvents.saveAndFlush(event);
        jdbc.update("INSERT INTO siem_auth_findings (id,grouping_hash,rule_id,policy_version,first_seen,last_seen,incident_id,severity,evidence_count) VALUES (?,?,?,?,?,?,?,?,?)",
                findingId,java.util.UUID.randomUUID().toString().replace("-","")+"0".repeat(32),"AUTH_TEST",1L,at,at,incident.getId(),"HIGH",1);
        jdbc.update("INSERT INTO siem_auth_finding_events (finding_id,event_id,request_id) VALUES (?,?,?)",findingId,eventId,event.getAuthRequestId());
    }

    private SiemDtos.Incident transition(SiemIncident incident, SiemDtos.TransitionAction action, User actor, String reason, IncidentConclusion conclusion) {
        long version = incidents.findById(incident.getId()).orElseThrow().getVersion();
        return workflow.transitionIncident(incident.getId(), new SiemDtos.TransitionIncident(version, action, reason, conclusion), auth(actor));
    }

    @Test
    void twoActualConcurrentTransactionsCannotBothClaimOneIncident() throws Exception {
        String suffix = "race-" + java.util.UUID.randomUUID().toString().substring(0, 8);
        User target = user("customer-" + suffix, "CUSTOMER");
        User first = user("soc-first-" + suffix, "SOC"), second = user("soc-second-" + suffix, "SOC");
        SiemIncident incident = incidents.saveAndFlush(incident("request_burst", 0, suffix, target.getId()));
        long version = incident.getVersion();
        var barrier = new java.util.concurrent.CyclicBarrier(2);
        try (var executor = java.util.concurrent.Executors.newFixedThreadPool(2)) {
            java.util.concurrent.Callable<Boolean> one = () -> raceClaim(incident.getId(), version, first, barrier);
            java.util.concurrent.Callable<Boolean> two = () -> raceClaim(incident.getId(), version, second, barrier);
            var a = executor.submit(one); var b = executor.submit(two);
            assertThat(List.of(a.get(10, java.util.concurrent.TimeUnit.SECONDS), b.get(10, java.util.concurrent.TimeUnit.SECONDS)))
                    .containsExactlyInAnyOrder(true, false);
        }
        var stored = incidents.findById(incident.getId()).orElseThrow();
        assertThat(stored.getStatus()).isEqualTo(IncidentStatus.IN_PROGRESS);
        assertThat(stored.getAssigneeUserId()).isIn(first.getId(), second.getId());
        assertActions(stored, "CLAIM");
    }

    private boolean raceClaim(String id, long version, User actor, java.util.concurrent.CyclicBarrier barrier) throws Exception {
        barrier.await(5, java.util.concurrent.TimeUnit.SECONDS);
        try {
            workflow.transitionIncident(id, new SiemDtos.TransitionIncident(version, SiemDtos.TransitionAction.CLAIM, null, null), auth(actor));
            return true;
        } catch (ConflictException | org.springframework.orm.ObjectOptimisticLockingFailureException expected) {
            return false;
        }
    }

    private void assertActions(SiemIncident incident, String... expected) {
        var records = history.findTop100ByIncidentIdOrderByCreatedAtDesc(incident.getId());
        assertThat(records).extracting(SiemIncidentHistory::getAction).containsExactlyInAnyOrder(expected);
        assertThat(records).allSatisfy(row -> {
            assertThat(row.getActorUserId()).isNotBlank(); assertThat(row.getCreatedAt()).isNotNull();
            assertThat(row.getNewValue()).isNotBlank();
        });
    }

    private User user(String id, String role) {
        User value = new User(); value.setId(id); value.setUsername(id.replace('-', '_')); value.setPassword("not-used-by-owned-workflow-matrix");
        value.setRole(role); value.setStatus("Hoat dong"); value.setDeleted(false); value.setHoTen("Owned SOC matrix actor");
        value.setAuthVersion(0L); value.setCreatedAt(LocalDateTime.now(ZoneOffset.UTC)); return users.saveAndFlush(value);
    }
    private UsernamePasswordAuthenticationToken auth(User value) {
        var principal = new CurrentUserPrincipal(value);
        return new UsernamePasswordAuthenticationToken(principal, null, principal.getAuthorities());
    }
    private SiemIncident incident(String family, int variant, String suffix, String customer) {
        LocalDateTime now = LocalDateTime.now(ZoneOffset.UTC);
        SiemIncident value = new SiemIncident(); value.setId("matrix-incident-" + suffix); value.setGroupingKey("matrix-group-" + suffix);
        value.setTitle(family + " owned evidence variant " + variant); value.setServiceId("flare-web"); value.setRuleId("AUTH_INVESTIGATION_" + family);
        value.setOrigin(IncidentOrigin.CORRELATION); value.setTargetUserId(customer);
        value.setBucketStart(now.minusHours(1)); value.setSourceIp("198.51.100." + (variant + 1)); value.setSourceSeverity("high");
        value.setScore(45 + variant * 5); value.setSeverity(IncidentSeverity.values()[variant % IncidentSeverity.values().length]);
        value.setClassification(variant % 2 == 0 ? IncidentClassification.INVESTIGATE : IncidentClassification.POTENTIAL_NOISE);
        value.setClassificationReason("Owned mixed evidence"); value.setMissingData(variant % 3 == 0);
        value.setStatus(IncidentStatus.NEW); value.setConclusion(IncidentConclusion.UNREVIEWED); value.setManualInvestigateOverride(false);
        value.setAlertCount(variant + 1); value.setDistinctRuleCount(1 + variant % 3); value.setFirstSeen(now.minusMinutes(30));
        value.setLastSeen(now.minusMinutes(15)); value.setCreatedAt(now); value.setUpdatedAt(now); return value;
    }
}
