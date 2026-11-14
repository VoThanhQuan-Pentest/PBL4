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

@SpringBootTest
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
    void allSixRulesPreviewAndRoundTripNativePublishingThenRestore() throws Exception {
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
}
