package com.flarefitness.backend.integration;

import static org.assertj.core.api.Assertions.*;
import com.flarefitness.backend.dto.auth.LoginRequest;
import com.flarefitness.backend.entity.User;
import com.flarefitness.backend.entity.siem.*;
import com.flarefitness.backend.exception.ConflictException;
import com.flarefitness.backend.repository.UserRepository;
import com.flarefitness.backend.repository.siem.SiemIncidentRepository;
import com.flarefitness.backend.security.*;
import com.flarefitness.backend.service.AuthService;
import com.flarefitness.backend.service.siem.SiemContainmentService;
import java.time.*;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.crypto.password.PasswordEncoder;

@org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc
@SpringBootTest(properties={"app.security.login.max-attempts-per-minute=100","app.security.login.max-account-attempts-per-minute=100"})
class SiemContainmentIntegrationTest extends ContainerizedIntegrationTest {
    @Autowired SiemContainmentService containment;
    @Autowired org.springframework.test.web.servlet.MockMvc http;
    @Autowired UserRepository users;
    @Autowired SiemIncidentRepository incidents;
    @Autowired com.flarefitness.backend.repository.siem.SiemSecurityEventRepository events;
    @Autowired PasswordEncoder passwords;
    @Autowired AuthService auth;
    @Autowired JwtTokenService jwt;
    @Autowired RedisTokenStore tokens;
    @Autowired com.flarefitness.backend.service.siem.SiemIncidentService workflow;
    @Autowired org.springframework.jdbc.core.JdbcTemplate jdbc;
    private User user(String role) {
        User u=new User();u.setId(UUID.randomUUID().toString());u.setUsername("practice-"+UUID.randomUUID());u.setRole(role);
        u.setPassword(passwords.encode("Practice#1234"));u.setHoTen("SOC-PRACTICE");u.setStatus("Hoat dong");u.setCreatedAt(LocalDateTime.now(ZoneOffset.UTC));
        return users.saveAndFlush(u);
    }
    private UsernamePasswordAuthenticationToken principal(User user) {return new UsernamePasswordAuthenticationToken(new CurrentUserPrincipal(user),null,new CurrentUserPrincipal(user).getAuthorities());}
    private SiemIncident incident(User actor,User target) {
        LocalDateTime now=LocalDateTime.now(ZoneOffset.UTC);
        SiemIncident i=new SiemIncident();i.setId(UUID.randomUUID().toString());i.setGroupingKey("practice:"+UUID.randomUUID());i.setTitle("SOC-PRACTICE isolation");
        i.setTargetUserId(target.getId());i.setAssigneeUserId(actor.getId());i.setOrigin(IncidentOrigin.CORRELATION);i.setNature(IncidentNature.SECURITY_DETECTION);i.setStatus(IncidentStatus.IN_PROGRESS);
        i.setSourceSeverity("high");i.setSeverity(IncidentSeverity.HIGH);i.setScore(90);i.setClassification(IncidentClassification.INVESTIGATE);i.setClassificationReason("Practice; not live detection");
        i.setConclusion(IncidentConclusion.UNREVIEWED);i.setCreatedAt(now);i.setFirstSeen(now);i.setLastSeen(now);i.setUpdatedAt(now);i.setBucketStart(now);
        SiemIncident saved=incidents.saveAndFlush(i);
        String eventId=UUID.randomUUID().toString(),findingId="auth-finding-"+UUID.randomUUID();
        var event=new SiemSecurityEvent();event.setId(eventId);event.setAuthRequestId(UUID.randomUUID().toString());event.setEventTimestamp(now);event.setCreatedAt(now);
        event.setActorUserId(target.getId());event.setTargetUserId(target.getId());event.setEventType("AUTH");event.setAction("LOGIN");event.setOutcome("SUCCESS");events.saveAndFlush(event);
        jdbc.update("INSERT INTO siem_auth_findings (id,grouping_hash,rule_id,policy_version,first_seen,last_seen,incident_id,severity,evidence_count) VALUES (?,?,?,?,?,?,?,?,?)",
            findingId,UUID.randomUUID().toString().replace("-","")+"0".repeat(32),"AUTH_TEST",1L,now,now,saved.getId(),"MEDIUM",1);
        jdbc.update("INSERT INTO siem_auth_finding_events (finding_id,event_id,request_id) VALUES (?,?,?)",findingId,eventId,event.getAuthRequestId());
        return saved;
    }
    @Test void apiRejectsCustomerResponseActionsAndArbitraryEvidenceStreams() throws Exception {
        var customer=principal(user("CUSTOMER"));
        var soc=principal(user("SOC"));
        String csrf=new com.fasterxml.jackson.databind.ObjectMapper().readTree(http.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get("/api/auth/csrf")).andReturn().getResponse().getContentAsString()).path("token").asText();
        String body="{\"request_id\":\"practice-api\",\"expected_version\":0,\"reason\":\"Investigating a customer account.\",\"duration\":\"15_MINUTES\"}";
        http.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post("/api/siem/incidents/unknown/containment-actions")
            .with(org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.authentication(customer))
            .cookie(new org.springframework.mock.web.MockCookie("XSRF-TOKEN",csrf)).header("X-XSRF-TOKEN",csrf)
            .contentType(org.springframework.http.MediaType.APPLICATION_JSON).content(body))
            .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.status().isForbidden());
        http.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get("/api/siem/evidence")
            .with(org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.authentication(soc))
            .param("from","2026-10-23T00:00:00").param("to","2026-10-24T00:00:00").param("dataset",".security"))
            .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.status().isBadRequest());
    }

    @Test void isolationIsVersionedIdempotentAndReleaseDoesNotRestoreOldTokens() {
        User actor=user("SOC"),target=user("CUSTOMER");SiemIncident incident=incident(actor,target);
        var old=auth.login(new LoginRequest(target.getUsername(),"Practice#1234"),"127.0.0.1","integration");
        long oldVersion=jwt.extractAuthVersion(old.accessToken());
        var request=new SiemContainmentService.Request(UUID.randomUUID().toString(),incident.getVersion(),"Confirmed customer isolation in practice case.","UNTIL_REVOKED");
        var action=containment.isolate(incident.getId(),request,principal(actor));
        assertThat(action.status()).isEqualTo("APPLIED");assertThat(action.expiresAt()).isNull();
        assertThat(containment.isolate(incident.getId(),request,principal(actor)).id()).isEqualTo(action.id());
        User isolated=users.findById(target.getId()).orElseThrow();assertThat(isolated.isSocIsolationActive()).isTrue();
        assertThat(isolated.getAuthVersion()).isGreaterThan(oldVersion);assertThat(new CurrentUserPrincipal(isolated).isAccountNonLocked()).isFalse();
        assertThatThrownBy(()->auth.login(new LoginRequest(target.getUsername(),"Practice#1234"),"127.0.0.1","integration")).isInstanceOf(RuntimeException.class);
        var release=new SiemContainmentService.Release(UUID.randomUUID().toString(),action.version(),"Recovery checks passed; allow new login.");
        assertThat(containment.release(action.id(),release,principal(actor)).status()).isEqualTo("RELEASED");
        assertThat(containment.release(action.id(),release,principal(actor)).status()).isEqualTo("RELEASED");
        User released=users.findById(target.getId()).orElseThrow();assertThat(released.isSocIsolationActive()).isFalse();
        assertThat(released.getAuthVersion()).isGreaterThan(oldVersion);
        assertThat(tokens.findUsername(old.accessToken())).isNull();
        assertThat(auth.login(new LoginRequest(target.getUsername(),"Practice#1234"),"127.0.0.1","integration").user().id()).isEqualTo(target.getId());
    }
    @Test void wrongAssigneeProtectedTargetAndStaleVersionAreRejected() {
        User actor=user("SOC"),customer=user("CUSTOMER"),other=user("SOC");
        SiemIncident incident=incident(actor,customer);
        var request=new SiemContainmentService.Request(UUID.randomUUID().toString(),incident.getVersion(),"Investigating account containment.","15_MINUTES");
        assertThatThrownBy(()->containment.isolate(incident.getId(),request,principal(user("SOC")))).isInstanceOf(AccessDeniedException.class);
        assertThatThrownBy(()->containment.isolate(incident.getId(),request,principal(other))).isInstanceOf(AccessDeniedException.class);
        var stale=new SiemContainmentService.Request(UUID.randomUUID().toString(),999L,request.reason(),request.duration());
        assertThatThrownBy(()->containment.isolate(incident.getId(),stale,principal(actor))).isInstanceOf(ConflictException.class);
        SiemIncident protectedCase=incident(actor,other);
        assertThatThrownBy(()->containment.isolate(protectedCase.getId(),new SiemContainmentService.Request(UUID.randomUUID().toString(),protectedCase.getVersion(),request.reason(),"UNTIL_REVOKED"),principal(actor))).isInstanceOf(AccessDeniedException.class);
        assertThat(users.findById(customer.getId()).orElseThrow().isSocIsolationActive()).isFalse();
    }

    @Test void confirmsTrueAndPersistsNotesWithoutManualVerification() {
        User actor=user("SOC");SiemIncident incident=incident(actor,user("CUSTOMER"));
        String note="Investigation confirmed from verified server evidence.";
        var close=new com.flarefitness.backend.dto.siem.SiemDtos.TransitionIncident(incident.getVersion(),
            com.flarefitness.backend.dto.siem.SiemDtos.TransitionAction.CLOSE,"Final analyst decision",IncidentConclusion.TRUE_POSITIVE,note);
        assertThat(workflow.transitionIncident(incident.getId(),close,principal(actor)).status()).isEqualTo(IncidentStatus.CLOSED);
        assertThat(workflow.getIncident(incident.getId()).notes()).extracting(com.flarefitness.backend.dto.siem.SiemDtos.Note::content).contains(note);
        assertThatThrownBy(()->workflow.transitionIncident(incident.getId(),close,principal(actor))).isInstanceOf(ConflictException.class);
        assertThat(workflow.getIncident(incident.getId()).notes().stream().filter(n->note.equals(n.content())).count()).isEqualTo(1);
    }

    @Test void unresolvedContainmentCannotBeVerifiedAsRecovered() {
        User actor=user("SOC"); SiemIncident incident=incident(actor,user("CUSTOMER"));
        String reason="Controlled fixture checks pending and failed response actions.";
        var action=containment.isolate(incident.getId(),new SiemContainmentService.Request(UUID.randomUUID().toString(),
            incident.getVersion(),reason,"15_MINUTES"),principal(actor));
        for(String state:List.of("PENDING","FAILED")) {
            jdbc.update("UPDATE siem_containment_actions SET status=? WHERE id=?",state,action.id());
            var check=new SiemContainmentService.Verification(UUID.randomUUID().toString(),
                incidents.findById(incident.getId()).orElseThrow().getVersion(),reason,"PASSED","PASSED");
            assertThatThrownBy(()->containment.verify(incident.getId(),check,principal(actor))).isInstanceOf(ConflictException.class);
            var close=new com.flarefitness.backend.dto.siem.SiemDtos.TransitionIncident(check.expectedVersion(),
                com.flarefitness.backend.dto.siem.SiemDtos.TransitionAction.CLOSE,reason,IncidentConclusion.TRUE_POSITIVE,"Must not be saved on failure");
            assertThatThrownBy(()->workflow.transitionIncident(incident.getId(),close,principal(actor))).isInstanceOf(ConflictException.class);
            assertThat(workflow.getIncident(incident.getId()).notes()).extracting(com.flarefitness.backend.dto.siem.SiemDtos.Note::content).doesNotContain("Must not be saved on failure");
        }
    }
    @Test void expiredLocksAllowNewLoginAndReleasingAnOldActionCannotUnlockANewerOne() {
        User actor=user("SOC"),customer=user("CUSTOMER");var caseRecord=incident(actor,customer);var principal=principal(actor);
        var old=containment.isolate(caseRecord.getId(),new SiemContainmentService.Request(UUID.randomUUID().toString(),caseRecord.getVersion(),"Expiry and overlapping action acceptance","15_MINUTES"),principal);
        var past=LocalDateTime.now(ZoneOffset.UTC).minusMinutes(1).withNano(0);
        var target=users.findById(customer.getId()).orElseThrow();target.setSocIsolatedUntil(past);users.saveAndFlush(target);
        jdbc.update("UPDATE siem_containment_actions SET expires_at=? WHERE id=?",past,old.id());
        assertThat(users.findById(customer.getId()).orElseThrow().isSocIsolationActive()).isFalse();
        assertThat(auth.login(new LoginRequest(customer.getUsername(),"Practice#1234"),"127.0.0.1","expiry-check").user().id()).isEqualTo(customer.getId());
        var current=workflow.getIncident(caseRecord.getId()).incident();
        var newer=containment.isolate(caseRecord.getId(),new SiemContainmentService.Request(UUID.randomUUID().toString(),current.version(),"New independent lock after previous expiry","UNTIL_REVOKED"),principal);
        containment.release(old.id(),new SiemContainmentService.Release(UUID.randomUUID().toString(),old.version(),"Release expired historical lock for audit"),principal);
        assertThat(users.findById(customer.getId()).orElseThrow().isSocIsolationActive()).isTrue();
        containment.release(newer.id(),new SiemContainmentService.Release(UUID.randomUUID().toString(),newer.version(),"Release current acceptance lock after verification"),principal);
        assertThat(users.findById(customer.getId()).orElseThrow().isSocIsolationActive()).isFalse();
    }

    @Autowired com.flarefitness.backend.service.siem.SiemAccountContextService accountContexts;
    @Test void accountContextUsesAuthenticatedActorsAndNeverTurnsSharedIpIntoAResponseTarget() {
        User soc=user("SOC"),one=user("CUSTOMER"),two=user("CUSTOMER");var incident=incident(soc,one);
        var at=LocalDateTime.now(ZoneOffset.UTC);incident.setServiceId("flare-web");incident.setSourceIp("203.0.113.62");incident.setTargetUserId(null);incident.setLastSeen(at);incidents.saveAndFlush(incident);
        var projected=workflow.incidentProjection(incident.getId());
        var scope=new com.flarefitness.backend.service.siem.SiemWorkspaceService.EvidenceScope(projected,
            new com.flarefitness.backend.service.siem.SiemEvidenceService.Filter(at.minusMinutes(5),at,null,null,incident.getSourceIp(),null,50),java.util.Set.of(),java.util.Set.of(),false);
        var failed=new SiemSecurityEvent();failed.setId(UUID.randomUUID().toString());failed.setEventType("AUTH");failed.setAction("LOGIN");failed.setOutcome("FAILURE");failed.setTargetUserId(one.getId());failed.setSourceIp(incident.getSourceIp());failed.setEventTimestamp(at.minusSeconds(1));failed.setCreatedAt(at);events.saveAndFlush(failed);
        assertThat(accountContexts.batch(java.util.Map.of(incident.getId(),scope)).get(incident.getId()).accounts()).isEmpty();
        for(User customer:List.of(one,two)){
            var event=new SiemSecurityEvent();event.setId(UUID.randomUUID().toString());event.setEventType("HTTP_REQUEST");event.setAction("API_REQUEST");event.setOutcome("SUCCESS");event.setActorUserId(customer.getId());event.setSourceIp(incident.getSourceIp());event.setEventTimestamp(at.minusSeconds(1));event.setCreatedAt(at);events.saveAndFlush(event);
        }
        var result=accountContexts.batch(java.util.Map.of(incident.getId(),scope)).get(incident.getId());
        assertThat(result.accounts()).extracting(com.flarefitness.backend.service.siem.SiemAccountContextService.Account::username).containsExactlyInAnyOrder(one.getUsername(),two.getUsername());
        assertThat(result.provenance()).isEqualTo("RELATED_IP_TIME");assertThat(incidents.findById(incident.getId()).orElseThrow().getTargetUserId()).isNull();
    }

}
