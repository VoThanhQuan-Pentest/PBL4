package com.flarefitness.backend.integration;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.flarefitness.backend.dto.auth.LoginRequest;
import com.flarefitness.backend.dto.siem.SiemDtos;
import com.flarefitness.backend.entity.User;
import com.flarefitness.backend.repository.UserRepository;
import com.flarefitness.backend.security.*;
import com.flarefitness.backend.service.AuthService;
import com.flarefitness.backend.service.siem.*;

import org.junit.jupiter.api.*;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

import java.nio.file.*;
import java.time.*;
import java.util.*;

/** Real MySQL/Redis/JWT/filter fixture, NOT native ELK or browser acceptance. */
@SpringBootTest(
        properties = {
            "soc.v2.sessions.observe-enabled=true",
            "soc.v2.sessions.enforce-enabled=true",
            "soc.demo.decoy-enabled=true",
            "soc.demo.validation-enabled=true",
            "soc.demo.fixture-user-a=validation_fixture_a",
            "soc.demo.fixture-user-b=validation_fixture_b",
            "siem.security-events.enabled=true",
            "siem.security-events.export-initial-delay-ms=600000",
            "app.security.login.max-attempts-per-minute=1000",
            "app.security.login.max-account-attempts-per-minute=1000"
        })
@AutoConfigureMockMvc
class SocValidationIntegrationTest extends ContainerizedIntegrationTest {
    static final Path KEY = key();

    static Path key() {
        try {
            Path path = Files.createTempFile("soc-validation-fixture-", ".key");
            byte[] bytes = new byte[32];
            new java.security.SecureRandom().nextBytes(bytes);
            Files.write(path, bytes);
            return path;
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry properties) {
        properties.add("soc.demo.validation-key-file", KEY::toString);
    }

    @AfterAll
    static void removeFixtureKey() throws Exception {
        Files.deleteIfExists(KEY);
    }

    @Autowired UserRepository users;
    @Autowired PasswordEncoder passwords;
    @Autowired AuthService auth;
    @Autowired SocValidationService validation;
    @Autowired SiemAlertIngestionService ingestion;
    @Autowired SiemDesktopV2Service desktop;
    @Autowired SiemIncidentService workflow;
    @Autowired JdbcTemplate jdbc;
    @Autowired MockMvc http;
    @MockitoBean SocResourceReadiness resources;
    User a, b, soc;
    UsernamePasswordAuthenticationToken operator;

    @BeforeEach
    void fixtures() {
        jdbc.update("UPDATE soc_automation_sessions SET state='STOPPED' WHERE state='ACTIVE'");
        when(resources.current())
                .thenReturn(
                        new SocResourceReadiness.Readiness(
                                "READY", true, false, "web-8", Instant.now(), List.of()));
        a = user("validation_fixture_a", "CUSTOMER");
        b = user("validation_fixture_b", "CUSTOMER");
        soc = user("validation_fixture_soc", "SOC");
        var principal = new CurrentUserPrincipal(soc);
        operator =
                new UsernamePasswordAuthenticationToken(
                        principal, null, principal.getAuthorities());
        jdbc.update(
                "UPDATE soc_validation_runs SET state='CANCELLED' WHERE state IN"
                    + " ('WAITING','RUNNING')");
    }

    User user(String username, String role) {
        return users.findByUsernameIgnoreCase(username)
                .orElseGet(
                        () -> {
                            var user = new User();
                            user.setId(UUID.randomUUID().toString());
                            user.setUsername(username);
                            user.setRole(role);
                            user.setPassword(passwords.encode("Fixture#12345"));
                            user.setHoTen("Validation fixture");
                            user.setStatus("Hoat dong");
                            user.setCreatedAt(LocalDateTime.now(ZoneOffset.UTC));
                            return users.saveAndFlush(user);
                        });
    }

    String login(User user) {
        return auth.login(
                        new LoginRequest(user.getUsername(), "Fixture#12345"),
                        "203.0.113.41",
                        "Chrome/123")
                .accessToken();
    }

    SocValidationService.Challenge mint(String run, SocValidationService.Kind kind, String label) {
        return validation.mint(
                run,
                new SocValidationService.Mint(
                        UUID.randomUUID().toString(),
                        kind,
                        label,
                        validation.get(run, operator).version()),
                operator);
    }

    void probe(String token, SocValidationService.Challenge challenge, int expected)
            throws Exception {
        var request =
                get("/api/demo/validation-probe")
                        .header("X-Flare-Validation-Challenge", challenge.nonce());
        if (token != null) request.header("Authorization", "Bearer " + token);
        http.perform(request).andExpect(status().is(expected));
    }

    void nativeAlertFixture(String event) {
        ingestion.ingest(
                List.of(
                        new SiemElasticGateway.ElasticAlert(
                                "fixture-alert-" + event,
                                ".alerts-security.alerts-flare-lab",
                                Instant.now().toString(),
                                SocDecoyLineage.RULE,
                                "flare-web",
                                List.of("127.0.0.1"),
                                "high",
                                "Decoy fixture",
                                Map.of(
                                        "source_event_id",
                                        event,
                                        "source_document_id",
                                        event,
                                        "source_index",
                                        ".ds-logs-flare.security-lab-2026.11.14-000001"))));
    }

    @Test
    void originalCaseAndRealDenialProveOnlyOneSessionWasRevoked() throws Exception {
        String a1 = login(a), a2 = login(a), b1 = login(b);
        var run =
                validation.start(
                        new SocValidationService.Start(
                                UUID.randomUUID().toString(),
                                SocValidationService.Scenario.SESSION_REVOKE,
                                com.flarefitness.backend.service.siem.SocDecoy.SERVER_CONFIG),
                        operator);
        for (var entry : Map.of("A1", a1, "A2", a2, "B1", b1).entrySet())
            probe(
                    entry.getValue(),
                    mint(run.id(), SocValidationService.Kind.BASELINE, entry.getKey()),
                    200);
        var trigger = mint(run.id(), SocValidationService.Kind.DECOY, "A1");
        http.perform(get("/api/demo/decoy-internal-export")
                        .header("Authorization", "Bearer " + a1)
                        .header("X-Flare-Validation-Challenge", trigger.nonce()))
                .andExpect(status().isNotFound());
        assertThat(jdbc.queryForObject(
                "SELECT COUNT(*) FROM soc_validation_observations WHERE run_id=? AND kind='DECOY'",
                Integer.class, run.id())).isZero();
        http.perform(
                        get("/api/demo/decoy-server-config")
                                .accept(org.springframework.http.MediaType.TEXT_HTML)
                                .header("Authorization", "Bearer " + a1)
                                .header("X-Flare-Validation-Challenge", trigger.nonce()))
                .andExpect(status().isNotFound())
                .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.content()
                        .contentTypeCompatibleWith(org.springframework.http.MediaType.TEXT_HTML));
        String event =
                jdbc.queryForObject(
                        "SELECT source_event_id FROM soc_validation_observations WHERE run_id=? AND"
                            + " kind='DECOY'",
                        String.class,
                        run.id());
        assertThat(event).isNotNull();
        assertThat(jdbc.queryForObject("SELECT decoy_id FROM siem_security_events WHERE id=?", String.class, event))
                .isEqualTo("SERVER_CONFIG");
        nativeAlertFixture(event);
        run = validation.get(run.id(), operator);
        assertThat(run.incidentId()).isNotNull();
        var incident = workflow.incidentProjection(run.incidentId());
        assertThat(incident.displayCode()).matches("INC-[0-9]{6}-[0-9]{5}");
        workflow.transitionIncident(
                incident.id(),
                new SiemDtos.TransitionIncident(
                        incident.version(), SiemDtos.TransitionAction.CLAIM, null, null),
                operator);
        incident = workflow.incidentProjection(incident.id());
        String session =
                jdbc.queryForObject(
                        "SELECT id FROM auth_sessions WHERE token_fingerprint=?",
                        String.class,
                        TokenFingerprint.sha256(a1));
        desktop.revoke(
                incident.id(),
                session,
                new SiemDesktopV2Service.Revoke(
                        incident.version(),
                        UUID.randomUUID().toString(),
                        "Revoke the exact source browser session",
                        a.getId()),
                operator);
        run = validation.get(run.id(), operator);
        assertThat(run.responseRequestId()).isNotNull();
        probe(a1, mint(run.id(), SocValidationService.Kind.AFTER_RESPONSE, "A1"), 401);
        probe(a2, mint(run.id(), SocValidationService.Kind.AFTER_RESPONSE, "A2"), 200);
        probe(b1, mint(run.id(), SocValidationService.Kind.AFTER_RESPONSE, "B1"), 200);
        run = validation.get(run.id(), operator);
        assertThat(run.state()).isEqualTo("PASSED");
        assertThat(run.resultCode()).isEqualTo("SINGLE_SESSION_ISOLATION_PROVEN");
    }

    @Test
    void missingCookieCannotBeMistakenForARevokedSessionAndOwnerIsChecked() throws Exception {
        var run =
                validation.start(
                        new SocValidationService.Start(
                                UUID.randomUUID().toString(),
                                SocValidationService.Scenario.SESSION_REVOKE),
                        operator);
        probe(null, mint(run.id(), SocValidationService.Kind.BASELINE, "A1"), 401);
        assertThat(validation.get(run.id(), operator).state()).isEqualTo("FAILED");
        String id = run.id();
        assertThatThrownBy(() -> validation.get(id, null))
                .isInstanceOf(org.springframework.security.access.AccessDeniedException.class);
    }

    @Autowired SiemWorkspaceService workspace;
    @Autowired SiemAccountContextService accountContexts;

    @Test
    void aGuestSharingTheFixtureIpNeverGetsAnAccountTarget() throws Exception {
        http.perform(get("/api/auth/me").header("Authorization", "Bearer " + login(a)))
                .andExpect(status().isOk());
        Thread.sleep(1100);
        var run =
                validation.start(
                        new SocValidationService.Start(
                                UUID.randomUUID().toString(), SocValidationService.Scenario.GUEST),
                        operator);
        var challenge = mint(run.id(), SocValidationService.Kind.DECOY, "GUEST");
        http.perform(
                        get("/api/demo/decoy-admin-backup")
                                .header("X-Flare-Validation-Challenge", challenge.nonce()))
                .andExpect(status().isNotFound());
        String event =
                jdbc.queryForObject(
                        "SELECT source_event_id FROM soc_validation_observations WHERE run_id=? AND"
                            + " kind='DECOY'",
                        String.class,
                        run.id());
        nativeAlertFixture(event);
        run = validation.get(run.id(), operator);
        assertThat(run.state()).isEqualTo("PASSED");
        assertThat(workspace.responseTargets(run.incidentId()).accounts()).isEmpty();
        var context =
                accountContexts
                        .batch(Map.of(run.incidentId(), workspace.scope(run.incidentId(), 50)))
                        .get(run.incidentId());
        assertThat(context.accounts()).isEmpty();
        assertThat(context.sourceStatus()).isEqualTo("GUEST");
        assertThat(workspace.scope(run.incidentId(), 50).eventIds()).contains(event);
    }

    @Test
    void aLostMintResponseCanBeResolvedByGetAndNonceIsConsumedOnlyOnce() throws Exception {
        var run =
                validation.start(
                        new SocValidationService.Start(
                                UUID.randomUUID().toString(),
                                SocValidationService.Scenario.SESSION_REVOKE),
                        operator);
        String request = UUID.randomUUID().toString();
        var input =
                new SocValidationService.Mint(
                        request, SocValidationService.Kind.BASELINE, "A1", run.version());
        var challenge = validation.mint(run.id(), input, operator);
        assertThat(validation.challenge(run.id(), request, operator).challenge().nonce())
                .isEqualTo(challenge.nonce());
        assertThat(validation.mint(run.id(), input, operator).nonce()).isEqualTo(challenge.nonce());
        String token = login(a);
        probe(token, challenge, 200);
        probe(token, challenge, 200);
        assertThat(
                        jdbc.queryForObject(
                                "SELECT COUNT(*) FROM soc_validation_observations WHERE"
                                    + " challenge_id=?",
                                Integer.class,
                                challenge.id()))
                .isEqualTo(1);
        assertThat(validation.challenge(run.id(), request, operator).state()).isEqualTo("CONSUMED");
        var stranger = user("validation_fixture_stranger", "SOC");
        var principal = new CurrentUserPrincipal(stranger);
        var other =
                new UsernamePasswordAuthenticationToken(
                        principal, null, principal.getAuthorities());
        String id = run.id();
        assertThatThrownBy(() -> validation.challenge(id, request, other))
                .isInstanceOf(com.flarefitness.backend.exception.ResourceNotFoundException.class);
    }
    @Autowired com.flarefitness.backend.security.AuthSessionRegistry registry;
    @Test void automaticSessionProofUsesSystemLedgerAndKeepsOtherSessions() throws Exception {
        String a1=login(a),a2=login(a),b1=login(b);String demo="auto-demo-"+UUID.randomUUID();var at=LocalDateTime.now(ZoneOffset.UTC);
        jdbc.update("INSERT INTO soc_automation_sessions(id,request_id,creator_id,mode,scenario,state,targets_json,revisions_json,reason,created_at,expires_at) VALUES (?,?,?,'ENFORCE','AUTO_SESSION_REVOKE','ACTIVE','[]','{}','Isolated validation fixture',?,?)",demo,UUID.randomUUID().toString(),soc.getId(),at,at.plusMinutes(30));
        var run=validation.start(new SocValidationService.Start(UUID.randomUUID().toString(),SocValidationService.Scenario.AUTO_SESSION_REVOKE),operator);
        for(var e:Map.of("A1",a1,"A2",a2,"B1",b1).entrySet())probe(e.getValue(),mint(run.id(),SocValidationService.Kind.BASELINE,e.getKey()),200);
        var trigger=mint(run.id(),SocValidationService.Kind.DECOY,"A1");http.perform(get("/api/demo/decoy-admin-backup").header("Authorization","Bearer "+a1).header("X-Flare-Validation-Challenge",trigger.nonce())).andExpect(status().isNotFound());
        String event=jdbc.queryForObject("SELECT source_event_id FROM soc_validation_observations WHERE run_id=? AND kind='DECOY'",String.class,run.id());nativeAlertFixture(event);run=validation.get(run.id(),operator);
        String source=jdbc.queryForObject("SELECT id FROM auth_sessions WHERE token_fingerprint=?",String.class,TokenFingerprint.sha256(a1));String decision="auto-decision-"+UUID.randomUUID();
        registry.revokeOne(source,a.getId(),"SYSTEM isolated automatic validation");
        jdbc.update("INSERT INTO soc_automation_decisions(id,session_id,incident_id,rule_id,target_type,target,action,state,reason,evidence_key,created_at) VALUES (?,?,?,'flare-lab-decoy-access','SESSION',?,'REVOKE_SESSION','APPLIED','SYSTEM verified original session',?,?)",decision,demo,run.incidentId(),source,com.flarefitness.backend.service.siem.SocValidationNonce.hash(decision),LocalDateTime.now(ZoneOffset.UTC));
        run=validation.get(run.id(),operator);assertThat(run.responseRequestId()).isEqualTo(decision);
        probe(a1,mint(run.id(),SocValidationService.Kind.AFTER_RESPONSE,"A1"),401);probe(a2,mint(run.id(),SocValidationService.Kind.AFTER_RESPONSE,"A2"),200);probe(b1,mint(run.id(),SocValidationService.Kind.AFTER_RESPONSE,"B1"),200);
        assertThat(validation.get(run.id(),operator).state()).isEqualTo("PASSED");
    }
}
