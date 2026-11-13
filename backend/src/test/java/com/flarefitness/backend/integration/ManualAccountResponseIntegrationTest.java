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
        var actor=user("SOC");var target=user("CUSTOMER");var principal=new CurrentUserPrincipal(actor);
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
}
