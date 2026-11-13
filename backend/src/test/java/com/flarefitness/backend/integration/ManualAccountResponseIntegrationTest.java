package com.flarefitness.backend.integration;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.when;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.flarefitness.backend.dto.auth.LoginRequest;
import com.flarefitness.backend.dto.siem.SiemDtos;
import com.flarefitness.backend.entity.User;
import com.flarefitness.backend.repository.UserRepository;
import com.flarefitness.backend.security.CurrentUserPrincipal;
import com.flarefitness.backend.security.RedisTokenStore;
import com.flarefitness.backend.service.AuthService;
import com.flarefitness.backend.service.siem.*;
import java.time.*;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.bean.override.mockito.MockitoBean;

@SpringBootTest(properties={"app.security.login.max-attempts-per-minute=100","app.security.login.max-account-attempts-per-minute=100"})
class ManualAccountResponseIntegrationTest extends ContainerizedIntegrationTest {
    @Autowired UserRepository users;
    @Autowired PasswordEncoder passwords;
    @Autowired SiemWorkspaceService workspace;
    @Autowired SiemIncidentService workflow;
    @Autowired SiemResponseActionService responses;
    @Autowired SiemContainmentService containment;
    @Autowired AuthService auth;
    @Autowired RedisTokenStore tokens;
    @MockitoBean SiemEvidenceService evidence;
    User user(String role){var u=new User();u.setId(UUID.randomUUID().toString());u.setUsername("account-flow-"+UUID.randomUUID());u.setRole(role);u.setPassword(passwords.encode("Fixture#12345"));u.setHoTen("Account flow fixture");u.setStatus("Hoat dong");u.setCreatedAt(LocalDateTime.now(ZoneOffset.UTC));return users.saveAndFlush(u);}
    @Test void aCaseFromAnAuthenticatedElkReferenceSupportsSessionRevocationIsolationAndRelease() throws Exception {
        var actor=user("SOC");var target=user("Khach hang");var principal=new CurrentUserPrincipal(actor);
        var soc=new UsernamePasswordAuthenticationToken(principal,null,principal.getAuthorities());
        var login=auth.login(new LoginRequest(target.getUsername(),"Fixture#12345"),"127.0.0.1","fixture");
        String index=".ds-logs-flare.security-lab-2026.11.13-000001",id=UUID.randomUUID().toString();
        var hit=new ObjectMapper().createObjectNode();hit.put("_index",index);hit.put("_id",id);var source=hit.putObject("_source");source.put("@timestamp",Instant.now().toString());source.putObject("user").put("id",target.getId()).put("name",target.getUsername());source.putObject("event").put("dataset","flare.security");source.putObject("source").put("ip","203.0.113.25");
        when(evidence.fetch(index,id)).thenReturn(hit);
        var created=workspace.create(new SiemWorkspaceService.Create("Verified account review",List.of(new SiemWorkspaceService.Reference(index,id))),soc);
        assertThat(created.targetUserId()).isEqualTo(target.getId());
        var claimed=workflow.transitionIncident(created.id(),new SiemDtos.TransitionIncident(created.version(),SiemDtos.TransitionAction.CLAIM,null,null),soc);
        responses.revokeCustomerSessions(claimed.id(),new SiemDtos.RevokeSessions(claimed.version(),UUID.randomUUID().toString(),"Verified customer session response"),soc);
        assertThat(tokens.findUsername(login.accessToken())).isNull();
        var current=workflow.getIncident(created.id()).incident();
        var action=containment.isolate(created.id(),new SiemContainmentService.Request(UUID.randomUUID().toString(),current.version(),"Verified customer isolation response","15_MINUTES"),soc);
        assertThat(users.findById(target.getId()).orElseThrow().isSocIsolationActive()).isTrue();
        containment.release(action.id(),new SiemContainmentService.Release(UUID.randomUUID().toString(),action.version(),"Release after account flow fixture"),soc);
        assertThat(users.findById(target.getId()).orElseThrow().isSocIsolationActive()).isFalse();
        assertThat(auth.login(new LoginRequest(target.getUsername(),"Fixture#12345"),"127.0.0.1","fixture").user().id()).isEqualTo(target.getId());
    }
    @Autowired com.flarefitness.backend.repository.siem.SiemIncidentRepository incidents;
    @Autowired com.flarefitness.backend.repository.siem.SiemSecurityEventRepository events;
    record LinkedFixture(User actor,User target,com.flarefitness.backend.entity.siem.SiemIncident incident,com.flarefitness.backend.entity.siem.SiemSecurityEvent event,com.fasterxml.jackson.databind.node.ObjectNode hit,UsernamePasswordAuthenticationToken auth,String index,String referenceId) { }
    static final java.util.concurrent.atomic.AtomicInteger nextIp=new java.util.concurrent.atomic.AtomicInteger(20);
    LinkedFixture ipCase() {
        var actor=user("SOC");var target=user("Khach hang");var principal=new CurrentUserPrincipal(actor);var soc=new UsernamePasswordAuthenticationToken(principal,null,principal.getAuthorities());
        var at=LocalDateTime.now(ZoneOffset.UTC).withNano(0);var i=new com.flarefitness.backend.entity.siem.SiemIncident();i.setId("ip-case-"+UUID.randomUUID());i.setGroupingKey("ip-case:"+UUID.randomUUID());i.setServiceId("flare-web");i.setTitle("HTTP flood fixture");i.setRuleId("flare-lab-high-request-rate");i.setSourceIp("203.0.113."+nextIp.incrementAndGet());i.setOrigin(com.flarefitness.backend.entity.siem.IncidentOrigin.ELASTIC);i.setStatus(com.flarefitness.backend.entity.siem.IncidentStatus.IN_PROGRESS);i.setAssigneeUserId(actor.getId());i.setScore(50);i.setSeverity(com.flarefitness.backend.entity.siem.IncidentSeverity.MEDIUM);i.setSourceSeverity("medium");i.setClassification(com.flarefitness.backend.entity.siem.IncidentClassification.INVESTIGATE);i.setClassificationReason("Verified IP detector fixture");i.setConclusion(com.flarefitness.backend.entity.siem.IncidentConclusion.UNREVIEWED);i.setCreatedAt(at);i.setFirstSeen(at);i.setLastSeen(at.plusMinutes(1));i.setUpdatedAt(at);i.setBucketStart(at);incidents.saveAndFlush(i);
        var event=new com.flarefitness.backend.entity.siem.SiemSecurityEvent();event.setId(UUID.randomUUID().toString());event.setEventTimestamp(at.plusSeconds(1));event.setCreatedAt(at);event.setSourceIp(i.getSourceIp());event.setActorUserId(target.getId());event.setEventType("HTTP_REQUEST");event.setAction("API_REQUEST");event.setOutcome("SUCCESS");events.saveAndFlush(event);
        String index=".ds-logs-flare.security-lab-2026.11.13-000001",ref=event.getId();var hit=new ObjectMapper().createObjectNode();hit.put("_index",index);hit.put("_id",ref);var source=hit.putObject("_source");source.put("@timestamp",event.getEventTimestamp().toInstant(ZoneOffset.UTC).toString());source.putObject("event").put("id",event.getId()).put("dataset","flare.security");source.putObject("user").put("id",target.getId()).put("name",target.getUsername());source.putObject("source").put("ip",i.getSourceIp());when(evidence.fetch(index,ref)).thenReturn(hit);
        return new LinkedFixture(actor,target,i,event,hit,soc,index,ref);
    }
    SiemWorkspaceService.LinkAccountTarget linkRequest(LinkedFixture f,long version){return new SiemWorkspaceService.LinkAccountTarget(version,new SiemWorkspaceService.Reference(f.index(),f.referenceId()),"Analyst verified the authenticated customer event");}
    @Test void anAssignedIpCaseRespondsDirectlyWithoutLinkingOrCreatingAnotherCase() {
        var f=ipCase();long before=incidents.count();var original=workflow.getIncident(f.incident().getId()).incident();
        assertThat(workspace.responseTargets(original.id()).accounts()).extracting(SiemWorkspaceService.ResponseAccount::id).containsExactly(f.target().getId());
        responses.revokeCustomerSessions(original.id(),new SiemDtos.RevokeSessions(original.version(),UUID.randomUUID().toString(),"Revoke authenticated customer directly"),f.auth());
        var current=workflow.getIncident(original.id()).incident();assertThat(current.targetUserId()).isNull();
        var isolated=containment.isolate(original.id(),new SiemContainmentService.Request(UUID.randomUUID().toString(),current.version(),"Isolation on the original IP incident","15_MINUTES"),f.auth());
        assertThat(users.findById(f.target().getId()).orElseThrow().isSocIsolationActive()).isTrue();
        assertThatThrownBy(()->auth.login(new LoginRequest(f.target().getUsername(),"Fixture#12345"),"127.0.0.1","fixture")).isInstanceOf(RuntimeException.class);
        var other=new CurrentUserPrincipal(user("SOC"));var otherSoc=new UsernamePasswordAuthenticationToken(other,null,other.getAuthorities());
        var closed=workflow.getIncident(original.id()).incident();workflow.transitionIncident(original.id(),new SiemDtos.TransitionIncident(closed.version(),SiemDtos.TransitionAction.CLOSE,"Close tested account incident",com.flarefitness.backend.entity.siem.IncidentConclusion.TRUE_POSITIVE),f.auth());
        assertThat(workflow.findIncidents(0,100,com.flarefitness.backend.entity.siem.IncidentStatus.CLOSED,null,null,SiemDtos.IncidentScope.ALL,SiemDtos.IncidentSort.COMPLETED,null,null,null).content()).extracting(SiemDtos.Incident::id).contains(original.id());
        assertThat(containment.page(0,50,"APPLIED",f.target().getUsername(),otherSoc).content()).hasSize(1);
        containment.release(isolated.id(),new SiemContainmentService.Release(UUID.randomUUID().toString(),isolated.version(),"Release after the incident was closed"),otherSoc);
        assertThat(users.findById(f.target().getId()).orElseThrow().isSocIsolationActive()).isFalse();assertThat(incidents.count()).isEqualTo(before);
        assertThat(containment.page(0,50,"RELEASED",f.target().getUsername(),otherSoc).content()).hasSize(1);
    }
    @Test void multipleAuthenticatedCustomersRequireAnExplicitValidSelection() {
        var f=ipCase();var second=user("CUSTOMER");var guest=user("CUSTOMER");var other=f.event();
        var event=new com.flarefitness.backend.entity.siem.SiemSecurityEvent();event.setId(UUID.randomUUID().toString());event.setCreatedAt(other.getCreatedAt());event.setEventTimestamp(other.getEventTimestamp());event.setSourceIp(other.getSourceIp());event.setActorUserId(second.getId());event.setEventType("HTTP_REQUEST");event.setAction("API_REQUEST");event.setOutcome("SUCCESS");events.saveAndFlush(event);
        String id=f.incident().getId();var current=workflow.getIncident(id).incident();
        assertThat(workspace.responseTargets(id).accounts()).hasSize(2);
        assertThatThrownBy(()->responses.revokeCustomerSessions(id,new SiemDtos.RevokeSessions(current.version(),UUID.randomUUID().toString(),"Do not guess between customer accounts"),f.auth())).isInstanceOf(com.flarefitness.backend.exception.BadRequestException.class);
        assertThatThrownBy(()->responses.revokeCustomerSessions(id,new SiemDtos.RevokeSessions(current.version(),UUID.randomUUID().toString(),"Reject an unrelated customer account",guest.getId()),f.auth())).isInstanceOf(org.springframework.security.access.AccessDeniedException.class);
        String request=UUID.randomUUID().toString();var result=responses.revokeCustomerSessions(id,new SiemDtos.RevokeSessions(current.version(),request,"Revoke the selected customer account",second.getId()),f.auth());assertThat(result.targetUserId()).isEqualTo(second.getId());
        assertThatThrownBy(()->responses.revokeCustomerSessions(id,new SiemDtos.RevokeSessions(current.version(),request,"Revoke the selected customer account",f.target().getId()),f.auth())).isInstanceOf(com.flarefitness.backend.exception.ConflictException.class);
        assertThat(users.findById(f.target().getId()).orElseThrow().getAuthVersion()).isZero();
    }
    @Test void accountBindingRejectsStaleVersionsWrongOwnersAndMismatchedEvidence() {
        var f=ipCase();String id=f.incident().getId();long version=f.incident().getVersion();
        assertThatThrownBy(()->workspace.linkAccountTarget(id,linkRequest(f,999L),f.auth())).isInstanceOf(com.flarefitness.backend.exception.ConflictException.class);
        var other=new CurrentUserPrincipal(user("SOC"));var wrongOwner=new UsernamePasswordAuthenticationToken(other,null,other.getAuthorities());
        assertThatThrownBy(()->workspace.linkAccountTarget(id,linkRequest(f,version),wrongOwner)).isInstanceOf(org.springframework.security.access.AccessDeniedException.class);
        f.hit().withObject("/_source/source").put("ip","203.0.113.99");
        assertThatThrownBy(()->workspace.linkAccountTarget(id,linkRequest(f,version),f.auth())).isInstanceOf(org.springframework.security.access.AccessDeniedException.class);
        f.hit().withObject("/_source/source").put("ip",f.incident().getSourceIp());f.event().setActorUserId(null);f.event().setTargetUserId(f.target().getId());f.event().setEventType("AUTH");f.event().setAction("LOGIN");f.event().setOutcome("FAILURE");events.saveAndFlush(f.event());
        assertThatThrownBy(()->workspace.linkAccountTarget(id,linkRequest(f,version),f.auth())).isInstanceOf(org.springframework.security.access.AccessDeniedException.class);
        var customerPrincipal=new CurrentUserPrincipal(f.target());var customerAuth=new UsernamePasswordAuthenticationToken(customerPrincipal,null,customerPrincipal.getAuthorities());
        assertThatThrownBy(()->workspace.linkAccountTarget(id,linkRequest(f,version),customerAuth)).isInstanceOf(org.springframework.security.access.AccessDeniedException.class);
        f.event().setActorUserId(f.target().getId());f.event().setEventType("HTTP_REQUEST");f.event().setAction("API_REQUEST");f.event().setOutcome("SUCCESS");f.event().setEventTimestamp(f.incident().getFirstSeen().minusMinutes(6));events.saveAndFlush(f.event());f.hit().withObject("/_source").put("@timestamp",f.event().getEventTimestamp().toInstant(ZoneOffset.UTC).toString());
        assertThatThrownBy(()->workspace.linkAccountTarget(id,linkRequest(f,version),f.auth())).isInstanceOf(org.springframework.security.access.AccessDeniedException.class);
        f.event().setEventTimestamp(f.incident().getFirstSeen().plusSeconds(1));f.event().setDemoLabel("DEMO_ONLY");events.saveAndFlush(f.event());f.hit().withObject("/_source").put("@timestamp",f.event().getEventTimestamp().toInstant(ZoneOffset.UTC).toString());
        assertThatThrownBy(()->workspace.linkAccountTarget(id,linkRequest(f,version),f.auth())).isInstanceOf(org.springframework.security.access.AccessDeniedException.class);
        f.event().setDemoLabel(null);events.saveAndFlush(f.event());f.target().setRole("SOC");users.saveAndFlush(f.target());
        assertThatThrownBy(()->workspace.linkAccountTarget(id,linkRequest(f,version),f.auth())).isInstanceOf(org.springframework.security.access.AccessDeniedException.class);
        assertThat(workflow.getIncident(id).incident().targetUserId()).isNull();
        assertThat(workflow.incidentHistory(id)).noneMatch(row->"ACCOUNT_TARGET_LINKED".equals(row.action()));
    }

}
