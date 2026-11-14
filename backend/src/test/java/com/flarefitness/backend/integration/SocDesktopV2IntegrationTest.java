package com.flarefitness.backend.integration;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.flarefitness.backend.dto.auth.LoginRequest;
import com.flarefitness.backend.dto.siem.SiemDtos;
import com.flarefitness.backend.entity.User;
import com.flarefitness.backend.entity.siem.*;
import com.flarefitness.backend.repository.UserRepository;
import com.flarefitness.backend.repository.siem.*;
import com.flarefitness.backend.security.*;
import com.flarefitness.backend.service.AuthService;
import com.flarefitness.backend.service.siem.*;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.test.web.servlet.MockMvc;

import java.time.*;
import java.util.*;
import java.util.concurrent.*;

@SpringBootTest(
        properties = {
            "soc.v2.sessions.observe-enabled=true",
            "soc.v2.sessions.enforce-enabled=true",
            "app.security.login.max-attempts-per-minute=1000",
            "app.security.login.max-account-attempts-per-minute=1000"
        })
@AutoConfigureMockMvc
class SocDesktopV2IntegrationTest extends ContainerizedIntegrationTest {
    @Autowired UserRepository users;
    @Autowired PasswordEncoder passwords;
    @Autowired SiemIncidentRepository incidents;
    @Autowired SiemSecurityEventRepository events;
    @Autowired AuthService auth;
    @Autowired AuthSessionRegistry registry;
    @Autowired SiemDesktopV2Service desktop;
    @Autowired SiemIncidentService workflow;
    @Autowired SiemResponseActionService responses;
    @Autowired SiemAlertIngestionService ingestion;
    @Autowired JdbcTemplate jdbc;
    @Autowired MockMvc http;
    @Autowired JwtTokenService jwt;
    @Autowired jakarta.persistence.EntityManager em;
    @MockitoSpyBean RedisTokenStore tokens;

    User user(String role) {
        var u = new User();
        u.setId(UUID.randomUUID().toString());
        u.setUsername("v2-" + UUID.randomUUID());
        u.setRole(role);
        u.setPassword(passwords.encode("Fixture#12345"));
        u.setHoTen("V2 acceptance");
        u.setStatus("Hoat dong");
        u.setCreatedAt(LocalDateTime.now(ZoneOffset.UTC));
        return users.saveAndFlush(u);
    }

    UsernamePasswordAuthenticationToken principal(User user) {
        var p = new CurrentUserPrincipal(user);
        return new UsernamePasswordAuthenticationToken(p, null, p.getAuthorities());
    }

    String login(User user) {
        return auth.login(
                        new LoginRequest(user.getUsername(), "Fixture#12345"),
                        "203.0.113.41",
                        "Firefox/120")
                .accessToken();
    }

    void accepted(String token) throws Exception {
        http.perform(
                        get("/api/auth/me")
                                .header("Authorization", "Bearer " + token)
                                .with(
                                        r -> {
                                            r.setRemoteAddr("203.0.113.41");
                                            r.addHeader("User-Agent", "Firefox/120");
                                            return r;
                                        }))
                .andExpect(status().isOk());
    }

    void denied(String token) throws Exception {
        http.perform(get("/api/auth/me").header("Authorization", "Bearer " + token))
                .andExpect(status().isUnauthorized());
    }

    SiemIncident incident(User soc, User customer) {
        var at = LocalDateTime.now(ZoneOffset.UTC).withNano(0);
        var i = new SiemIncident();
        i.setId("case-" + UUID.randomUUID());
        i.setGroupingKey("v2-case-" + UUID.randomUUID());
        i.setServiceId("flare-web");
        i.setRuleId("flare-lab-high-request-rate");
        i.setSourceIp("203.0.113.41");
        i.setTitle("Controlled V2 acceptance");
        i.setOrigin(IncidentOrigin.ELASTIC);
        i.setNature(IncidentNature.ELASTIC_DETECTION);
        i.setStatus(IncidentStatus.IN_PROGRESS);
        i.setAssigneeUserId(soc.getId());
        i.setSeverity(IncidentSeverity.MEDIUM);
        i.setSourceSeverity("medium");
        i.setScore(50);
        i.setClassification(IncidentClassification.INVESTIGATE);
        i.setClassificationReason("Server authenticated acceptance traffic");
        i.setConclusion(IncidentConclusion.UNREVIEWED);
        i.setCreatedAt(at);
        i.setUpdatedAt(at);
        i.setFirstSeen(at.minusSeconds(30));
        i.setLastSeen(at.plusSeconds(30));
        i.setBucketStart(at);
        incidents.saveAndFlush(i);
        var event = new SiemSecurityEvent();
        event.setId(UUID.randomUUID().toString());
        event.setEventType("HTTP_REQUEST");
        event.setAction("API_REQUEST");
        event.setOutcome("SUCCESS");
        event.setActorUserId(customer.getId());
        event.setSourceIp(i.getSourceIp());
        event.setEventTimestamp(at);
        event.setCreatedAt(at);
        events.saveAndFlush(event);
        return i;
    }

    String session(String token) {
        return jdbc.queryForObject(
                "SELECT id FROM auth_sessions WHERE token_fingerprint=?",
                String.class,
                TokenFingerprint.sha256(token));
    }

    @Test
    void aSingleSessionRevokeDoesNotAffectAnotherBrowserOrAnotherAccountAndIsIdempotent()
            throws Exception {
        var soc = user("SOC");
        var a = user("Khach hang");
        var b = user("CUSTOMER");
        var i = incident(soc, a);
        String a1 = login(a), a2 = login(a), b1 = login(b);
        accepted(a1);
        accepted(a2);
        accepted(b1);
        String request = UUID.randomUUID().toString();
        var input =
                new SiemDesktopV2Service.Revoke(
                        i.getVersion(),
                        request,
                        "Revoke only browser one in the original incident",
                        a.getId());
        doThrow(new RuntimeException("isolated cleanup outage"))
                .when(tokens)
                .revokeCaptured(anyString(), anySet());
        try {
            desktop.revoke(i.getId(), session(a1), input, principal(soc));
            desktop.revoke(i.getId(), session(a1), input, principal(soc));
            denied(a1);
            accepted(a2);
            accepted(b1);
        } finally {
            doCallRealMethod().when(tokens).revokeCaptured(anyString(), anySet());
        }
        assertThat(
                        new AuthSessionRegistry(jdbc, users, jwt, tokens, em, false, false)
                                .accepted(a1, a.getId(), null, null))
                .as("Turning rollout flags off must not resurrect durable revocations")
                .isFalse();
        assertThat(users.findById(a.getId()).orElseThrow().getAuthVersion()).isZero();
        assertThat(
                        jdbc.queryForObject(
                                "SELECT COUNT(*) FROM siem_single_session_revocations WHERE"
                                        + " request_id=?",
                                Long.class,
                                request))
                .isEqualTo(1);
        var current = workflow.getIncident(i.getId()).incident();
        assertThatThrownBy(
                        () ->
                                desktop.revoke(
                                        i.getId(),
                                        session(b1),
                                        new SiemDesktopV2Service.Revoke(
                                                current.version(),
                                                UUID.randomUUID().toString(),
                                                "Reject a session belonging to the other account",
                                                a.getId()),
                                        principal(soc)))
                .isInstanceOf(org.springframework.security.access.AccessDeniedException.class);
        assertThat(desktop.sessions(i.getId(), a.getId(), 0, 1).hasNext()).isTrue();
        assertThat(desktop.sessions(i.getId(), a.getId(), 1, 1).content()).hasSize(1);
        assertThat(desktop.operation(request, principal(soc)).state()).isEqualTo("APPLIED");
        assertThat(desktop.operation(request, principal(user("SOC"))).state()).isEqualTo("UNKNOWN");
    }

    @Test
    void aFreshLoginAfterTheVersionCommitSurvivesDelayedCleanup() throws Exception {
        var soc = user("SOC");
        var a = user("CUSTOMER");
        var i = incident(soc, a);
        String old = login(a);
        accepted(old);
        var entered = new CountDownLatch(1);
        var release = new CountDownLatch(1);
        var executor = Executors.newSingleThreadExecutor();
        doAnswer(
                        call -> {
                            entered.countDown();
                            assertThat(release.await(15, TimeUnit.SECONDS)).isTrue();
                            return call.callRealMethod();
                        })
                .when(tokens)
                .revokeCaptured(eq(a.getUsername()), anySet());
        try {
            var revoke =
                    executor.submit(
                            () ->
                                    responses.revokeCustomerSessions(
                                            i.getId(),
                                            new SiemDtos.RevokeSessions(
                                                    i.getVersion(),
                                                    UUID.randomUUID().toString(),
                                                    "Race acceptance revoke previous auth"
                                                            + " generation",
                                                    a.getId()),
                                            principal(soc)));
            assertThat(entered.await(15, TimeUnit.SECONDS)).isTrue();
            String fresh = login(a);
            release.countDown();
            revoke.get(15, TimeUnit.SECONDS);
            accepted(fresh);
            denied(old);
        } finally {
            release.countDown();
            executor.shutdownNow();
            doCallRealMethod().when(tokens).revokeCaptured(anyString(), anySet());
        }
    }

    @org.springframework.transaction.annotation.Transactional
    @Test
    void retainedResponseEvidenceSurvivesTheThirtyDayPurgeAndGroupsDoNotMoveCaseOwnership() {
        var soc = user("SOC");
        var a = user("CUSTOMER");
        var i = incident(soc, a);
        responses.revokeCustomerSessions(
                i.getId(),
                new SiemDtos.RevokeSessions(
                        i.getVersion(),
                        UUID.randomUUID().toString(),
                        "Retain the verified server event through expiry",
                        a.getId()),
                principal(soc));
        String event =
                jdbc.queryForObject(
                        "SELECT verified_event_id FROM siem_response_actions WHERE incident_id=?",
                        String.class,
                        i.getId());
        var past = LocalDateTime.now(ZoneOffset.UTC).minusDays(31);
        jdbc.update(
                "UPDATE siem_security_events SET event_timestamp=?,exported_at=? WHERE id=?",
                past,
                past,
                event);
        events.purgeProcessedBefore(LocalDateTime.now(ZoneOffset.UTC).minusDays(30));
        assertThat(events.existsById(event)).isTrue();
        var group =
                desktop.createGroup(
                        new SiemDesktopV2Service.CreateGroup(
                                "Owned investigation",
                                UUID.randomUUID().toString(),
                                "Link related incidents without changing workflow"),
                        principal(soc));
        var link =
                new SiemDesktopV2Service.Member(
                        group.version(),
                        i.getId(),
                        "LINK",
                        UUID.randomUUID().toString(),
                        "Same investigation reviewed by SOC operator");
        var linked = desktop.member(group.id(), link, principal(soc));
        desktop.member(group.id(), link, principal(soc));
        assertThat(linked.incidentIds()).containsExactly(i.getId());
        assertThat(incidents.findById(i.getId()).orElseThrow().getAssigneeUserId())
                .isEqualTo(soc.getId());
        assertThat(desktop.investigation(i.getId()).snapshots()).isNotEmpty();
    }

    @Test
    void newActivityCreatesALinkedIncidentAndLateEvidenceNeverReopensHistory() {
        var soc = user("SOC");
        String ip = "203.0.113." + (50 + new Random().nextInt(150));
        var base = LocalDateTime.of(2026, 11, 14, 7, 20, 0);
        var first = alert(ip, base, "first");
        ingestion.ingest(List.of(first));
        String id =
                jdbc.queryForObject(
                        "SELECT incident_id FROM siem_alert_refs WHERE elastic_alert_id=?",
                        String.class,
                        first.id());
        var initial = workflow.getIncident(id).incident();
        var claimed =
                workflow.transitionIncident(
                        id,
                        new SiemDtos.TransitionIncident(
                                initial.version(), SiemDtos.TransitionAction.CLAIM, null, null),
                        principal(soc));
        workflow.transitionIncident(
                id,
                new SiemDtos.TransitionIncident(
                        claimed.version(),
                        SiemDtos.TransitionAction.CLOSE,
                        "Close the reviewed source alert",
                        IncidentConclusion.TRUE_POSITIVE),
                principal(soc));
        var closed = incidents.findById(id).orElseThrow();
        closed.setClosedAt(base.plusSeconds(2));
        incidents.saveAndFlush(closed);
        var fresh = alert(ip, base.plusSeconds(3), "new");
        ingestion.ingest(List.of(fresh));
        ingestion.ingest(List.of(fresh));
        String next =
                jdbc.queryForObject(
                        "SELECT incident_id FROM siem_alert_refs WHERE elastic_alert_id=?",
                        String.class,
                        fresh.id());
        assertThat(next).isNotEqualTo(id);
        assertThat(incidents.findById(next).orElseThrow().getPreviousIncidentId()).isEqualTo(id);
        ingestion.ingest(List.of(alert(ip, base.plusSeconds(1), "late")));
        var original = incidents.findById(id).orElseThrow();
        assertThat(original.getStatus()).isEqualTo(IncidentStatus.CLOSED);
        assertThat(original.getConclusion()).isEqualTo(IncidentConclusion.TRUE_POSITIVE);
        assertThat(original.getAssigneeUserId()).isEqualTo(soc.getId());
    }

    @Test
    void v2RoutesEnforceCustomerDenialCsrfOwnershipAndDoNotLeakSessionSecrets() throws Exception {
        var soc = user("SOC");
        var other = user("SOC");
        var customer = user("CUSTOMER");
        var i = incident(soc, customer);
        String socToken = login(soc), customerToken = login(customer), otherToken = login(other);
        accepted(customerToken);
        http.perform(get("/api/siem/v2/pipeline-health")).andExpect(status().isUnauthorized());
        http.perform(
                        get("/api/siem/v2/pipeline-health")
                                .header("Authorization", "Bearer " + customerToken))
                .andExpect(status().isForbidden());
        String path =
                "/api/siem/v2/incidents/"
                        + i.getId()
                        + "/sessions/"
                        + session(customerToken)
                        + "/revoke";
        String body =
                new com.fasterxml.jackson.databind.ObjectMapper()
                        .writeValueAsString(
                                Map.of(
                                        "request_id",
                                        UUID.randomUUID().toString(),
                                        "expected_version",
                                        i.getVersion(),
                                        "target_user_id",
                                        customer.getId(),
                                        "reason",
                                        "HTTP ownership and CSRF acceptance"));
        http.perform(
                        org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post(
                                        path)
                                .header("Authorization", "Bearer " + socToken)
                                .contentType("application/json")
                                .content(body))
                .andExpect(status().isForbidden());
        http.perform(
                        org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post(
                                        path)
                                .header("Authorization", "Bearer " + otherToken)
                                .with(
                                        org.springframework.security.test.web.servlet.request
                                                .SecurityMockMvcRequestPostProcessors.csrf())
                                .contentType("application/json")
                                .content(body))
                .andExpect(status().isForbidden());
        var list =
                http.perform(
                                get("/api/siem/v2/incidents/"
                                                + i.getId()
                                                + "/accounts/"
                                                + customer.getId()
                                                + "/sessions")
                                        .header("Authorization", "Bearer " + socToken))
                        .andExpect(status().isOk())
                        .andReturn()
                        .getResponse()
                        .getContentAsString();
        assertThat(list)
                .doesNotContain(
                        customerToken,
                        TokenFingerprint.sha256(customerToken),
                        "token_fingerprint",
                        "password");
        http.perform(
                        org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post(
                                        path)
                                .header("Authorization", "Bearer " + socToken)
                                .with(
                                        org.springframework.security.test.web.servlet.request
                                                .SecurityMockMvcRequestPostProcessors.csrf())
                                .contentType("application/json")
                                .content(body))
                .andExpect(status().isOk());
        denied(customerToken);
    }

    @Test
    @org.junit.jupiter.api.condition.EnabledIfSystemProperty(
            named = "soc.frozen.desktop.dir",
            matches = "/.+")
    void schema44InstalledDesktopCanReadTheCurrentIncidentWireContract() throws Exception {
        var soc = user("SOC");
        var customer = user("CUSTOMER");
        var incident = incident(soc, customer);
        var mapper =
                new com.fasterxml.jackson.databind.ObjectMapper()
                        .registerModule(new com.fasterxml.jackson.datatype.jsr310.JavaTimeModule())
                        .setPropertyNamingStrategy(
                                com.fasterxml.jackson.databind.PropertyNamingStrategies.SNAKE_CASE)
                        .disable(
                                com.fasterxml.jackson.databind.SerializationFeature
                                        .WRITE_DATES_AS_TIMESTAMPS);
        byte[] body = mapper.writeValueAsBytes(workflow.getIncident(incident.getId()));
        var server =
                com.sun.net.httpserver.HttpServer.create(
                        new java.net.InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext(
                "/api/siem/incidents/" + incident.getId(),
                x -> {
                    x.getResponseHeaders().set("Content-Type", "application/json");
                    x.sendResponseHeaders(200, body.length);
                    try (var out = x.getResponseBody()) {
                        out.write(body);
                    }
                });
        server.start();
        var directory = java.nio.file.Path.of(System.getProperty("soc.frozen.desktop.dir"));
        try (var paths = java.nio.file.Files.list(directory)) {
            var jars =
                    paths.filter(path -> path.toString().endsWith(".jar"))
                            .map(
                                    path -> {
                                        try {
                                            return path.toUri().toURL();
                                        } catch (Exception e) {
                                            throw new IllegalStateException(e);
                                        }
                                    })
                            .toArray(java.net.URL[]::new);
            try (var loader =
                    new java.net.URLClassLoader(jars, ClassLoader.getPlatformClassLoader())) {
                var type = loader.loadClass("com.flarefitness.monitor.api.SiemApiClient");
                var client =
                        type.getConstructor(String.class)
                                .newInstance("http://127.0.0.1:" + server.getAddress().getPort());
                var response =
                        ((CompletableFuture<?>)
                                        type.getMethod("incident", String.class)
                                                .invoke(client, incident.getId()))
                                .get(10, TimeUnit.SECONDS);
                var detail = response.getClass().getMethod("incident").invoke(response);
                assertThat(detail.getClass().getMethod("id").invoke(detail))
                        .isEqualTo(incident.getId());
            }
        } finally {
            server.stop(0);
        }
    }

    @Test
    void repairingAnIncompleteDuplicatePreservesTheOriginalEventClock() {
        String alertId = "repair-" + UUID.randomUUID();
        var original = LocalDateTime.of(2026, 11, 14, 5, 10, 0);
        String detected = original.plusMinutes(7).atOffset(ZoneOffset.UTC).toString();
        var context =
                Map.<String, Object>of(
                        "source_event_at", original.atOffset(ZoneOffset.UTC).toString());
        ingestion.ingest(
                List.of(
                        new SiemElasticGateway.ElasticAlert(
                                alertId,
                                "controlled-index",
                                detected,
                                "flare-lab-high-request-rate",
                                "flare-web",
                                List.of(),
                                "medium",
                                "Incomplete source",
                                context)));
        ingestion.ingest(
                List.of(
                        new SiemElasticGateway.ElasticAlert(
                                alertId,
                                "controlled-index",
                                detected,
                                "flare-lab-high-request-rate",
                                "flare-web",
                                List.of("203.0.113.222"),
                                "medium",
                                "Repaired source",
                                context)));
        var at =
                jdbc.queryForObject(
                        "SELECT event_timestamp FROM siem_alert_refs WHERE elastic_alert_id=?",
                        (row, n) -> row.getObject(1, LocalDateTime.class),
                        alertId);
        assertThat(at).isEqualTo(original);
        assertThat(
                        jdbc.queryForObject(
                                "SELECT COUNT(*) FROM siem_alert_refs WHERE elastic_alert_id=?",
                                Long.class,
                                alertId))
                .isEqualTo(1);
    }

    SiemElasticGateway.ElasticAlert alert(String ip, LocalDateTime at, String suffix) {
        return new SiemElasticGateway.ElasticAlert(
                "v2-alert-" + UUID.randomUUID() + suffix,
                ".alerts-security.alerts-default-000001",
                at.atOffset(ZoneOffset.UTC).toString(),
                "flare-lab-high-request-rate",
                "flare-web",
                List.of(ip),
                "medium",
                "HTTP flood",
                Map.of("threshold", "30", "observed_count", "31", "revision", "2"));
    }
}
