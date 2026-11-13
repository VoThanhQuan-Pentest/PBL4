package com.flarefitness.backend.integration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.flarefitness.backend.dto.auth.LoginRequest;
import com.flarefitness.backend.dto.siem.SiemDtos;
import com.flarefitness.backend.entity.User;
import com.flarefitness.backend.entity.siem.IncidentClassification;
import com.flarefitness.backend.entity.siem.IncidentConclusion;
import com.flarefitness.backend.entity.siem.IncidentOrigin;
import com.flarefitness.backend.entity.siem.IncidentSeverity;
import com.flarefitness.backend.entity.siem.IncidentStatus;
import com.flarefitness.backend.entity.siem.SiemIncident;
import com.flarefitness.backend.entity.siem.IncidentNature;
import com.flarefitness.backend.entity.siem.SiemSecurityEvent;
import com.flarefitness.backend.repository.UserRepository;
import com.flarefitness.backend.repository.siem.SiemIncidentRepository;
import com.flarefitness.backend.repository.siem.SiemResponseActionRepository;
import com.flarefitness.backend.repository.siem.SiemSecurityEventRepository;
import com.flarefitness.backend.security.CurrentUserPrincipal;
import com.flarefitness.backend.service.AuthService;
import com.flarefitness.backend.service.siem.SiemResponseActionService;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.mock.web.MockCookie;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.jdbc.core.JdbcTemplate;

@SpringBootTest(properties = {
        "app.security.login.max-attempts-per-minute=100",
        "app.security.login.max-account-attempts-per-minute=100"
})
@AutoConfigureMockMvc
class SocSessionResponseIntegrationTest extends ContainerizedIntegrationTest {
    @Autowired private UserRepository users;
    @Autowired private SiemIncidentRepository incidents;
    @Autowired private SiemResponseActionRepository actions;
    @Autowired private SiemSecurityEventRepository securityEvents;
    @Autowired private JdbcTemplate jdbc;
    @Autowired private PasswordEncoder passwords;
    @Autowired private AuthService authService;
    @Autowired private SiemResponseActionService responseActions;
    @Autowired private MockMvc mockMvc;

    @Test
    void onlyAssignedSocCanRevokeWithDirectAuthEvidenceAndOldCustomerJwtStopsWorking() throws Exception {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        User customer = user("customer-" + suffix, "customer_" + suffix, "Khach hang");
        User soc = user("soc-" + suffix, "soc_" + suffix, "SOC");
        User otherSoc = user("soc-other-" + suffix, "soc_other_" + suffix, "SOC");
        String oldToken = authService.login(new LoginRequest(customer.getUsername(), "Integration#1"),
                "127.0.0.1").accessToken();
        mockMvc.perform(get("/api/auth/me").cookie(new MockCookie("access_token", oldToken)))
                .andExpect(status().isOk());

        SiemIncident incident = new SiemIncident();
        incident.setId("auth-response-" + suffix);
        incident.setGroupingKey("auth-response-group-" + suffix);
        incident.setServiceId("flare-web");
        incident.setRuleId("AUTH_LOGIN_SENSITIVE_CHAIN");
        incident.setSourceIp("203.0.113.55");
        incident.setOrigin(IncidentOrigin.CORRELATION);
        incident.setNature(IncidentNature.SECURITY_DETECTION);
        incident.setTargetUserId(customer.getId());
        incident.setBucketStart(LocalDateTime.now(ZoneOffset.UTC).minusHours(1));
        incident.setTitle("Suspected customer account takeover");
        incident.setSourceSeverity("high");
        incident.setScore(80);
        incident.setSeverity(IncidentSeverity.HIGH);
        incident.setClassification(IncidentClassification.INVESTIGATE);
        incident.setClassificationReason("Server-authored authentication evidence");
        incident.setMissingData(false);
        incident.setStatus(IncidentStatus.IN_PROGRESS);
        incident.setConclusion(IncidentConclusion.UNREVIEWED);
        incident.setAssigneeUserId(soc.getId());
        incident.setManualInvestigateOverride(false);
        incident.setAlertCount(1);
        incident.setDistinctRuleCount(1);
        incident.setFirstSeen(incident.getBucketStart());
        incident.setLastSeen(incident.getBucketStart().plusMinutes(15));
        incident.setCreatedAt(LocalDateTime.now(ZoneOffset.UTC));
        incident.setUpdatedAt(LocalDateTime.now(ZoneOffset.UTC));
        incidents.saveAndFlush(incident);
        LocalDateTime eventAt=LocalDateTime.now(ZoneOffset.UTC);
        String eventId=UUID.randomUUID().toString(),findingId="auth-finding-"+UUID.randomUUID();
        var evidence=new SiemSecurityEvent();evidence.setId(eventId);evidence.setAuthRequestId(UUID.randomUUID().toString());
        evidence.setEventTimestamp(eventAt);evidence.setCreatedAt(eventAt);evidence.setActorUserId(customer.getId());
        evidence.setTargetUserId(customer.getId());evidence.setEventType("AUTH");evidence.setAction("LOGIN");evidence.setOutcome("SUCCESS");
        securityEvents.saveAndFlush(evidence);
        jdbc.update("INSERT INTO siem_auth_findings (id,grouping_hash,rule_id,policy_version,first_seen,last_seen,incident_id,severity,evidence_count) VALUES (?,?,?,?,?,?,?,?,?)",
                findingId,UUID.randomUUID().toString().replace("-","")+"0".repeat(32),"AUTH_TEST",1L,eventAt,eventAt,incident.getId(),"HIGH",1);
        jdbc.update("INSERT INTO siem_auth_finding_events (finding_id,event_id,request_id) VALUES (?,?,?)",findingId,eventId,evidence.getAuthRequestId());
        SiemDtos.RevokeSessions request = new SiemDtos.RevokeSessions(incident.getVersion(),
                "soc-revoke-" + suffix, "Confirmed account takeover indicators");

        assertThatThrownBy(() -> responseActions.revokeCustomerSessions(
                incident.getId(), request, principal(customer))).isInstanceOf(AccessDeniedException.class);
        assertThatThrownBy(() -> responseActions.revokeCustomerSessions(
                incident.getId(), request, principal(otherSoc))).isInstanceOf(AccessDeniedException.class);
        assertThat(users.findById(customer.getId()).orElseThrow().getAuthVersion()).isZero();

        SiemDtos.SessionRevocationResult result = responseActions.revokeCustomerSessions(
                incident.getId(), request, principal(soc));
        assertThat(result.newAuthVersion()).isEqualTo(1);
        assertThat(actions.findByRequestId(request.requestId())).isPresent();
        assertThat(responseActions.revokeCustomerSessions(incident.getId(), request, principal(soc)).id())
                .isEqualTo(result.id());
        assertThat(users.findById(customer.getId()).orElseThrow().getAuthVersion()).isEqualTo(1);

        mockMvc.perform(get("/api/auth/me").cookie(new MockCookie("access_token", oldToken)))
                .andExpect(status().isUnauthorized());
        String newToken = authService.login(new LoginRequest(customer.getUsername(), "Integration#1"),
                "127.0.0.1").accessToken();
        mockMvc.perform(get("/api/auth/me").cookie(new MockCookie("access_token", newToken)))
                .andExpect(status().isOk());
    }

    private User user(String id, String username, String role) {
        User user = new User();
        user.setId(id);
        user.setUsername(username);
        user.setPassword(passwords.encode("Integration#1"));
        user.setRole(role);
        user.setHoTen("SOC response fixture");
        user.setStatus("Hoat dong");
        user.setDeleted(false);
        user.setCreatedAt(LocalDateTime.now(ZoneOffset.UTC));
        return users.saveAndFlush(user);
    }

    private UsernamePasswordAuthenticationToken principal(User user) {
        CurrentUserPrincipal principal = new CurrentUserPrincipal(user);
        return new UsernamePasswordAuthenticationToken(principal, null, principal.getAuthorities());
    }
}
