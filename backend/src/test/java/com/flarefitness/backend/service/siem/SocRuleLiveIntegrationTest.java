package com.flarefitness.backend.service.siem;

import static org.assertj.core.api.Assertions.*;

import com.flarefitness.backend.entity.User;
import com.flarefitness.backend.integration.ContainerizedIntegrationTest;
import com.flarefitness.backend.security.CurrentUserPrincipal;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import java.time.*;
import java.util.*;

@SpringBootTest(properties={"soc.v2.sessions.observe-enabled=true","soc.v2.sessions.enforce-enabled=true",
        "soc.demo.decoy-enabled=true","siem.security-events.enabled=true","siem.security-events.export-initial-delay-ms=600000"})
@org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc
@EnabledIfEnvironmentVariable(
        named = "SOC_RULE_LIVE_ORIGIN",
        matches = "http://127\\.0\\.0\\.1:[0-9]+")
class SocRuleLiveIntegrationTest extends ContainerizedIntegrationTest {
    @Autowired SocRuleService rules;
    @Autowired SocRulePublisher publisher;

    @DynamicPropertySource
    static void nativePublisher(DynamicPropertyRegistry properties) {
        properties.add("soc.v2.rules.kibana-origin", () -> System.getenv("SOC_RULE_LIVE_ORIGIN"));
        properties.add("soc.v2.rules.api-key-file", () -> System.getenv("SOC_RULE_LIVE_KEY"));
        properties.add("soc.v2.rules.space", () -> "flare-lab");
        properties.add("soc.v2.rules.publish-enabled", () -> "true");
    }

    SocRuleService.Mutation mutation(long version) {
        return new SocRuleService.Mutation(
                version, UUID.randomUUID().toString(), "Isolated native ELK contract acceptance");
    }

    void await(String job) throws Exception {
        for (int i = 0; i < 20; i++) {
            rules.runNext();
            var state = rules.job(job);
            if (!List.of("PENDING", "RUNNING").contains(state.state())) {
                assertThat(state.state()).as(state.toString()).isEqualTo("SUCCEEDED");
                return;
            }
            Thread.sleep(200);
        }
        throw new AssertionError("Native job timed out");
    }

    @Test
    void allOwnedRulesPreviewAndRoundTripNativePublishingThenRestore() throws Exception {
        var user = new User();
        user.setId("isolated-rule-operator");
        user.setUsername("isolated-rule-operator");
        user.setRole("SOC");
        var principal = new CurrentUserPrincipal(user);
        var auth =
                new UsernamePasswordAuthenticationToken(
                        principal, null, principal.getAuthorities());
        for (var row : rules.list()) {
            String id = row.ruleId();
            var active = rules.refresh(id, mutation(row.version()), auth);
            var original = active.activeDefinition();
            Integer threshold =
                    original.has("threshold")
                            ? original.path("threshold").path("value").asInt() + 1
                            : null;
            var draft =
                    rules.draft(
                            id,
                            new SocRuleService.Draft(
                                    active.version(),
                                    UUID.randomUUID().toString(),
                                    "Preview and publish this owned rule in an isolated lab",
                                    threshold,
                                    2,
                                    "MEDIUM",
                                    false,
                                    List.of("203.0.113.0/24"),
                                    List.of("/healthz")),
                            auth);
            var preview =
                    rules.preview(
                            draft.id(),
                            new SocRuleService.Preview(
                                    rules.catalog(id).version(),
                                    UUID.randomUUID().toString(),
                                    "Native preview must complete without warnings or errors",
                                    2,
                                    LocalDateTime.now(ZoneOffset.UTC).withNano(0)),
                            auth);
            await(preview.id());
            var publish = rules.publish(draft.id(), mutation(rules.catalog(id).version()), auth);
            await(publish.id());
            assertThat(publisher.read(id).path("enabled").asBoolean()).isFalse();
            assertThat(rules.catalog(id).activeRevision()).isEqualTo(draft.id());
            var restored =
                    rules.restore(
                            active.activeRevision(), mutation(rules.catalog(id).version()), auth);
            var check =
                    rules.preview(
                            restored.id(),
                            new SocRuleService.Preview(
                                    rules.catalog(id).version(),
                                    UUID.randomUUID().toString(),
                                    "Preview original immutable revision before restoring",
                                    1,
                                    LocalDateTime.now(ZoneOffset.UTC).withNano(0)),
                            auth);
            await(check.id());
            await(rules.publish(restored.id(), mutation(rules.catalog(id).version()), auth).id());
            assertThat(rules.catalog(id).activeDefinition()).isEqualTo(original);
        }
    }

    @Autowired com.flarefitness.backend.repository.UserRepository users;
    @Autowired org.springframework.security.crypto.password.PasswordEncoder passwords;
    @Autowired com.flarefitness.backend.service.AuthService authService;
    @Autowired com.flarefitness.backend.repository.siem.SiemSecurityEventRepository events;
    @Autowired org.springframework.test.web.servlet.MockMvc http;
    @Autowired com.fasterxml.jackson.databind.ObjectMapper json;
    @Autowired SecurityEventExportWorker exporter;
    @Autowired SiemElasticGateway gateway;
    @Autowired SocDecoyLineage lineage;
    @Autowired SiemAlertIngestionService ingestion;
    @Autowired SiemWorkspaceService workspace;

    com.fasterxml.jackson.databind.JsonNode elastic(String method,String path,String body) throws Exception {
        String origin=System.getenv("SOC_RULE_LIVE_ELASTIC_ORIGIN");
        assertThat(origin).matches("http://127\\.0\\.0\\.1:[0-9]+");
        var request=java.net.http.HttpRequest.newBuilder(java.net.URI.create(origin+path))
                .timeout(Duration.ofSeconds(10)).header("Content-Type","application/json")
                .header("Authorization","Basic "+Base64.getEncoder().encodeToString("elastic:isolated-soc-v2-fixture-password".getBytes(java.nio.charset.StandardCharsets.UTF_8)))
                .method(method,body==null?java.net.http.HttpRequest.BodyPublishers.noBody():java.net.http.HttpRequest.BodyPublishers.ofString(body)).build();
        var response=java.net.http.HttpClient.newHttpClient().send(request,java.net.http.HttpResponse.BodyHandlers.ofString());
        assertThat(response.statusCode()).as("Native fixture HTTP status").isBetween(200,299);
        return json.readTree(response.body());
    }
    @Test void aRealNativeQueryAlertRetainsTheExactSourceAndSession() throws Exception {
        var user=new User();user.setId(UUID.randomUUID().toString());user.setUsername("native-decoy-"+UUID.randomUUID());
        user.setRole("CUSTOMER");user.setPassword(passwords.encode("Fixture#12345"));user.setHoTen("Native query fixture");
        user.setStatus("Hoat dong");user.setCreatedAt(LocalDateTime.now(ZoneOffset.UTC));users.saveAndFlush(user);
        String token=authService.login(new com.flarefitness.backend.dto.auth.LoginRequest(user.getUsername(),"Fixture#12345"),"127.0.0.1","Chrome/123").accessToken();
        http.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get("/api/demo/decoy-admin-backup").header("Authorization","Bearer "+token))
                .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.status().isNotFound());
        var event=events.findAll().stream().filter(e->"DECOY_ACCESS".equals(e.getAction())&&user.getId().equals(e.getActorUserId())).findFirst().orElseThrow();
        String document=org.springframework.test.util.ReflectionTestUtils.invokeMethod(exporter,"asJson",event);
        elastic("PUT","/logs-flare.security-lab/_create/"+event.getId()+"?refresh=wait_for",document);
        String search=json.writeValueAsString(Map.of("size",10,"query",Map.of("bool",Map.of("filter",List.of(
                Map.of("term",Map.of("kibana.alert.rule.rule_id",SocDecoyLineage.RULE)),Map.of("term",Map.of("event.id",event.getId())))))));
        com.fasterxml.jackson.databind.JsonNode hits=null;
        long deadline=System.nanoTime()+Duration.ofSeconds(180).toNanos();
        while(System.nanoTime()<deadline) {
            var result=elastic("POST","/.alerts-security.alerts-flare-lab/_search?ignore_unavailable=true",search);hits=result.path("hits").path("hits");
            if(!hits.isEmpty())break;Thread.sleep(2000);
        }
        assertThat(hits).isNotNull();assertThat(hits.size()).isGreaterThan(0);
        var alert=gateway.parseAlert(hits.get(0));var source=lineage.resolve(alert);
        assertThat(source).isNotNull();assertThat(source.eventId()).isEqualTo(event.getId());
        assertThat(source.sessionId()).isEqualTo(event.getSourceSessionId()).isNotNull();
        ingestion.ingest(List.of(alert));
        var id=jdbc.queryForObject("SELECT incident_id FROM siem_incident_source_events WHERE event_id=?",String.class,event.getId());
        assertThat(workspace.responseTargets(id).accounts()).extracting(SiemWorkspaceService.ResponseAccount::id).containsExactly(user.getId());
    }
    @Autowired org.springframework.jdbc.core.JdbcTemplate jdbc;
}
