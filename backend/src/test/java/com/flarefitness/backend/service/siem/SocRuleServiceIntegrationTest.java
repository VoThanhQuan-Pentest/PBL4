package com.flarefitness.backend.service.siem;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import com.fasterxml.jackson.databind.*;
import com.flarefitness.backend.entity.User;
import com.flarefitness.backend.integration.ContainerizedIntegrationTest;
import com.flarefitness.backend.security.CurrentUserPrincipal;

import org.junit.jupiter.api.*;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.test.context.bean.override.mockito.MockitoBean;

import java.time.*;
import java.util.*;
import java.util.concurrent.atomic.AtomicReference;

@SpringBootTest
class SocRuleServiceIntegrationTest extends ContainerizedIntegrationTest {
    @Autowired SocRuleService rules;
    @Autowired ObjectMapper json;
    @Autowired JdbcTemplate jdbc;
    @MockitoBean SocRulePublisher publisher;

    UsernamePasswordAuthenticationToken soc() {
        var u = new User();
        u.setId("rule-operator");
        u.setUsername("rule-operator");
        u.setRole("SOC");
        var p = new CurrentUserPrincipal(u);
        return new UsernamePasswordAuthenticationToken(p, null, p.getAuthorities());
    }

    String request() {
        return UUID.randomUUID().toString();
    }

    String id = "flare-lab-high-request-rate";

    SocRuleService.Mutation mutation(long version) {
        return new SocRuleService.Mutation(
                version, request(), "Controlled rule management acceptance");
    }

    void workUntil(String id) throws Exception {
        for (int n = 0; n < 60; n++) {
            if (List.of("SUCCEEDED", "FAILED", "UNKNOWN").contains(rules.job(id).state())) return;
            rules.runNext();
            Thread.sleep(20);
        }
        throw new AssertionError("Rule job did not complete");
    }

    @Test
    void previewPublishReadbackDriftAndRestoreUseImmutableDefinitionsAndNoResponseActions()
            throws Exception {
        when(publisher.enabled()).thenReturn(true);
        var remote = new AtomicReference<JsonNode>(rules.catalog(id).template().deepCopy());
        when(publisher.read(eq(id))).thenAnswer(call -> remote.get().deepCopy());
        doAnswer(
                        call -> {
                            remote.set(((JsonNode) call.getArgument(0)).deepCopy());
                            return null;
                        })
                .when(publisher)
                .update(any());
        var preview =
                json.readTree(
                        "{\"isAborted\":false,\"previewId\":\"controlled\",\"logs\":[{\"warnings\":[],\"errors\":[]}]}");
        when(publisher.preview(any(), anyInt(), any(), any())).thenReturn(preview);
        var actual = rules.refresh(id, mutation(rules.catalog(id).version()), soc());
        var input =
                new SocRuleService.Draft(
                        actual.version(),
                        request(),
                        "Adjust owned demo threshold with explicit exceptions",
                        31,
                        2,
                        "MEDIUM",
                        true,
                        List.of("203.0.113.0/24"),
                        List.of("/api/health"));
        var revision = rules.draft(id, input, soc());
        assertThat(rules.draft(id, input, soc()).id()).isEqualTo(revision.id());
        assertThat(revision.definition().path("actions").size()).isZero();
        assertThat(remote.get().path("threshold").path("value").asInt()).isEqualTo(30);
        long version = rules.catalog(id).version();
        assertThatThrownBy(() -> rules.publish(revision.id(), mutation(version), soc()))
                .isInstanceOf(com.flarefitness.backend.exception.ConflictException.class);
        var job =
                rules.preview(
                        revision.id(),
                        new SocRuleService.Preview(
                                version,
                                request(),
                                "Preview exact rolling windows before applying",
                                61,
                                LocalDateTime.now(ZoneOffset.UTC).withNano(0)),
                        soc());
        workUntil(job.id());
        assertThat(rules.job(job.id()).state()).isEqualTo("SUCCEEDED");
        assertThat(rules.job(job.id()).result().path("chunks").asInt()).isEqualTo(2);
        verify(publisher, times(2)).preview(any(), anyInt(), any(), any());
        var publish = rules.publish(revision.id(), mutation(version), soc());
        workUntil(publish.id());
        assertThat(rules.job(publish.id()).state()).isEqualTo("SUCCEEDED");
        assertThat(remote.get().path("threshold").path("value").asInt()).isEqualTo(31);
        assertThat(rules.catalog(id).activeRevision()).isEqualTo(revision.id());
        var restored =
                rules.restore(
                        actual.activeRevision(), mutation(rules.catalog(id).version()), soc());
        assertThat(restored.id()).isNotEqualTo(actual.activeRevision());
        assertThat(remote.get().path("threshold").path("value").asInt()).isEqualTo(31);
        long next = rules.catalog(id).version();
        var pre =
                rules.preview(
                        restored.id(),
                        new SocRuleService.Preview(
                                next,
                                request(),
                                "Preview restored revision without mutating live rule",
                                1,
                                LocalDateTime.now(ZoneOffset.UTC)),
                        soc());
        workUntil(pre.id());
        var drifted = (com.fasterxml.jackson.databind.node.ObjectNode) remote.get().deepCopy();
        drifted.put("risk_score", 99);
        remote.set(drifted);
        var blocked = rules.publish(restored.id(), mutation(next), soc());
        workUntil(blocked.id());
        assertThat(rules.job(blocked.id()).state()).isEqualTo("FAILED");
        assertThat(rules.job(blocked.id()).errorCode()).isEqualTo("RULE_DRIFT");
        assertThat(remote.get().path("risk_score").asInt()).isEqualTo(99);
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM siem_ip_blocks", Long.class)).isZero();
    }

    @Test
    void incompletePreviewAndUnsupportedTemplatesNeverPublish() throws Exception {
        when(publisher.enabled()).thenReturn(true);
        String rule = "flare-lab-auth-bruteforce";
        var baseline = rules.catalog(rule).template();
        when(publisher.read(rule)).thenReturn(baseline);
        var actual = rules.refresh(rule, mutation(rules.catalog(rule).version()), soc());
        var revision =
                rules.draft(
                        rule,
                        new SocRuleService.Draft(
                                actual.version(),
                                request(),
                                "Preview warning must prohibit publishing this revision",
                                3,
                                5,
                                "HIGH",
                                true,
                                List.of(),
                                List.of()),
                        soc());
        when(publisher.preview(any(), anyInt(), any(), any()))
                .thenReturn(
                        json.readTree(
                                "{\"isAborted\":false,\"logs\":[{\"warnings\":[\"partial\"],\"errors\":[]}]}"));
        var job =
                rules.preview(
                        revision.id(),
                        new SocRuleService.Preview(
                                rules.catalog(rule).version(),
                                request(),
                                "Incomplete source data must be visible to the operator",
                                1,
                                LocalDateTime.now(ZoneOffset.UTC)),
                        soc());
        workUntil(job.id());
        assertThat(rules.job(job.id()).state()).isEqualTo("FAILED");
        assertThatThrownBy(
                        () ->
                                rules.publish(
                                        revision.id(),
                                        mutation(rules.catalog(rule).version()),
                                        soc()))
                .isInstanceOf(com.flarefitness.backend.exception.ConflictException.class);
        assertThatThrownBy(() -> rules.catalog("arbitrary-external-rule"))
                .isInstanceOf(com.flarefitness.backend.exception.ResourceNotFoundException.class);
        verify(publisher, never()).update(any());
    }

    @Test
    void aLostPublishReplyReconcilesByReadingTheDesiredDefinitionWithoutRepeatingTheWrite()
            throws Exception {
        when(publisher.enabled()).thenReturn(true);
        String rule = "flare-lab-web-scan-404";
        var remote = new AtomicReference<JsonNode>(rules.catalog(rule).template().deepCopy());
        when(publisher.read(rule)).thenAnswer(c -> remote.get().deepCopy());
        var actual = rules.refresh(rule, mutation(rules.catalog(rule).version()), soc());
        var revision =
                rules.draft(
                        rule,
                        new SocRuleService.Draft(
                                actual.version(),
                                request(),
                                "Publish confirmation must survive a lost remote reply",
                                6,
                                2,
                                "MEDIUM",
                                true,
                                List.of(),
                                List.of()),
                        soc());
        when(publisher.preview(any(), anyInt(), any(), any()))
                .thenReturn(
                        json.readTree(
                                "{\"isAborted\":false,\"logs\":[{\"warnings\":[],\"errors\":[]}]}"));
        var pre =
                rules.preview(
                        revision.id(),
                        new SocRuleService.Preview(
                                rules.catalog(rule).version(),
                                request(),
                                "Successful bounded preview for the changed rule",
                                1,
                                LocalDateTime.now(ZoneOffset.UTC)),
                        soc());
        workUntil(pre.id());
        doAnswer(
                        c -> {
                            remote.set(((JsonNode) c.getArgument(0)).deepCopy());
                            throw new com.flarefitness.backend.exception
                                    .ServiceUnavailableException("Controlled lost reply");
                        })
                .when(publisher)
                .update(any());
        var job = rules.publish(revision.id(), mutation(rules.catalog(rule).version()), soc());
        workUntil(job.id());
        assertThat(rules.job(job.id()).state()).isEqualTo("UNKNOWN");
        rules.reconcile(job.id(), mutation(rules.catalog(rule).version()), soc());
        workUntil(job.id());
        assertThat(rules.job(job.id()).state()).isEqualTo("SUCCEEDED");
        verify(publisher, times(1)).update(any());
    }
    @Test void retirementIsExplicitIdempotentAndCannotReenableTheOldHeuristic() throws Exception {
        String retired="flare-lab-high-web-heuristic";when(publisher.enabled()).thenReturn(true);
        var remote=rules.catalog(retired).template().deepCopy();((com.fasterxml.jackson.databind.node.ObjectNode)remote).put("enabled",true);
        when(publisher.read(retired)).thenReturn(remote);var current=rules.refresh(retired,mutation(rules.catalog(retired).version()),soc());
        assertThatThrownBy(()->rules.draft(retired,new SocRuleService.Draft(current.version(),request(),"Do not reactivate retired logic",null,2,"HIGH",true,List.of(),List.of()),soc())).isInstanceOf(com.flarefitness.backend.exception.BadRequestException.class);
        var input=mutation(current.version());var disabled=rules.adopt(retired,input,soc());assertThat(disabled.definition().path("enabled").asBoolean()).isFalse();
        assertThat(rules.adopt(retired,input,soc()).id()).isEqualTo(disabled.id());
        assertThat(rules.list()).hasSize(13);
    }
}
