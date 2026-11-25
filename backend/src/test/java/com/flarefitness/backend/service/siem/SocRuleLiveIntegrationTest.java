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

@SpringBootTest(
        properties = {
            "soc.v2.sessions.observe-enabled=true",
            "soc.v2.sessions.enforce-enabled=true",
            "soc.demo.decoy-enabled=true",
            "soc.automation.enabled=true",
            "soc.automation.initial-delay-ms=600000",
            "siem.initial-delay-ms=600000",
            "siem.prevention.initial-delay-ms=600000",
            "siem.security-events.enabled=true",
            "siem.security-events.export-initial-delay-ms=600000"
        })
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
        properties.add("siem.enabled", () -> "true");
        properties.add(
                "siem.elasticsearch.url", () -> System.getenv("SOC_RULE_LIVE_ELASTIC_ORIGIN"));
        properties.add("siem.elasticsearch.username", () -> "elastic");
        properties.add(
                "siem.elasticsearch.password-file",
                () -> System.getenv("SOC_RULE_LIVE_ELASTIC_PASSWORD_FILE"));
    }

    @org.junit.jupiter.api.BeforeEach
    void isolatedPlaintextTransport() {
        assertThat(System.getenv("SOC_RULE_LIVE_ELASTIC_ORIGIN"))
                .matches("http://127\\.0\\.0\\.1:[0-9]+");
        org.springframework.test.util.ReflectionTestUtils.setField(
                gateway,
                "httpClient",
                java.net.http.HttpClient.newBuilder()
                        .followRedirects(java.net.http.HttpClient.Redirect.NEVER)
                        .build());
    }

    @org.junit.jupiter.api.AfterEach
    void nativeOutboxExportsToTheOwnedPrivateFixture() throws Exception {
        var path = java.nio.file.Path.of(System.getenv("SIEM_SECURITY_EVENTS_OUTPUT_FILE"));
        assertThat(path.getParent().getFileName().toString()).startsWith("soc-v2-fixture-");
        exporter.exportPending();
        assertThat(java.nio.file.Files.isRegularFile(path)).isTrue();
        assertThat(java.nio.file.Files.isSymbolicLink(path)).isFalse();
        assertThat(
                        jdbc.queryForObject(
                                "SELECT COUNT(*) FROM siem_security_events WHERE exported_at IS"
                                    + " NULL",
                                Integer.class))
                .as("Security event outbox must drain, rather than silently remain pending")
                .isZero();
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

    com.fasterxml.jackson.databind.JsonNode elastic(String method, String path, String body)
            throws Exception {
        String origin = System.getenv("SOC_RULE_LIVE_ELASTIC_ORIGIN");
        assertThat(origin).matches("http://127\\.0\\.0\\.1:[0-9]+");
        var request =
                java.net.http.HttpRequest.newBuilder(java.net.URI.create(origin + path))
                        .timeout(Duration.ofSeconds(10))
                        .header("Content-Type", "application/json")
                        .header(
                                "Authorization",
                                "Basic "
                                        + Base64.getEncoder()
                                                .encodeToString(
                                                        "elastic:isolated-soc-v2-fixture-password"
                                                                .getBytes(
                                                                        java.nio.charset
                                                                                .StandardCharsets
                                                                                .UTF_8)))
                        .method(
                                method,
                                body == null
                                        ? java.net.http.HttpRequest.BodyPublishers.noBody()
                                        : java.net.http.HttpRequest.BodyPublishers.ofString(body))
                        .build();
        var response =
                java.net.http.HttpClient.newHttpClient()
                        .send(request, java.net.http.HttpResponse.BodyHandlers.ofString());
        assertThat(response.statusCode()).as("Native fixture HTTP status").isBetween(200, 299);
        return json.readTree(response.body());
    }

    @Test
    void aRealNativeQueryAlertRetainsTheExactSourceAndSession() throws Exception {
        var user = new User();
        user.setId(UUID.randomUUID().toString());
        user.setUsername("native-decoy-" + UUID.randomUUID());
        user.setRole("CUSTOMER");
        user.setPassword(passwords.encode("Fixture#12345"));
        user.setHoTen("Native query fixture");
        user.setStatus("Hoat dong");
        user.setCreatedAt(LocalDateTime.now(ZoneOffset.UTC));
        users.saveAndFlush(user);
        String token =
                authService
                        .login(
                                new com.flarefitness.backend.dto.auth.LoginRequest(
                                        user.getUsername(), "Fixture#12345"),
                                "127.0.0.1",
                                "Chrome/123")
                        .accessToken();
        var expected = new java.util.LinkedHashMap<String, String>();
        for (String path : SocDecoy.paths()) {
            var decoy = SocDecoy.at(path);
            http.perform(
                            org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get(
                                            path)
                                    .header("Authorization", "Bearer " + token))
                    .andExpect(
                            org.springframework.test.web.servlet.result.MockMvcResultMatchers
                                    .status()
                                    .isNotFound());
            var event =
                    events.findAll().stream()
                            .filter(
                                    e ->
                                            "DECOY_ACCESS".equals(e.getAction())
                                                    && user.getId().equals(e.getActorUserId())
                                                    && decoy.name().equals(e.getDecoyId()))
                            .findFirst()
                            .orElseThrow();
            String document =
                    org.springframework.test.util.ReflectionTestUtils.invokeMethod(
                            exporter, "asJson", event);
            elastic(
                    "PUT",
                    "/logs-flare.security-lab/_create/" + event.getId() + "?refresh=wait_for",
                    document);
            expected.put(event.getId(), decoy.name());
            Thread.sleep(1100);
        }
        String search =
                json.writeValueAsString(
                        Map.of(
                                "size",
                                10,
                                "query",
                                Map.of(
                                        "bool",
                                        Map.of(
                                                "filter",
                                                List.of(
                                                        Map.of(
                                                                "term",
                                                                Map.of(
                                                                        "kibana.alert.rule.rule_id",
                                                                        SocDecoyLineage.RULE)),
                                                        Map.of(
                                                                "terms",
                                                                Map.of(
                                                                        "event.id",
                                                                        expected.keySet())))))));
        com.fasterxml.jackson.databind.JsonNode hits = null;
        long deadline = System.nanoTime() + Duration.ofSeconds(180).toNanos();
        while (System.nanoTime() < deadline) {
            var result =
                    elastic(
                            "POST",
                            "/.alerts-security.alerts-flare-lab/_search?ignore_unavailable=true",
                            search);
            hits = result.path("hits").path("hits");
            if (hits.size() >= expected.size()) break;
            Thread.sleep(2000);
        }
        assertThat(hits).isNotNull();
        assertThat(hits.size()).isEqualTo(expected.size());
        var observed = new java.util.HashSet<String>();
        for (var hit : hits) {
            var alert = gateway.parseAlert(hit);
            var source = lineage.resolve(alert);
            assertThat(source).isNotNull();
            assertThat(observed.add(source.eventId())).isTrue();
            assertThat(hit.path("_source").path("flare").path("decoy_id").asText())
                    .isEqualTo(expected.get(source.eventId()));
            assertThat(source.sessionId())
                    .isEqualTo(events.findById(source.eventId()).orElseThrow().getSourceSessionId())
                    .isNotNull();
            ingestion.ingest(List.of(alert));
            var id =
                    jdbc.queryForObject(
                            "SELECT incident_id FROM siem_incident_source_events WHERE event_id=?",
                            String.class,
                            source.eventId());
            assertThat(workspace.responseTargets(id).accounts())
                    .extracting(SiemWorkspaceService.ResponseAccount::id)
                    .containsExactly(user.getId());
        }
        assertThat(observed).containsExactlyInAnyOrderElementsOf(expected.keySet());
    }

    @Autowired org.springframework.jdbc.core.JdbcTemplate jdbc;
    @Autowired SocAutomationService automation;

    @org.springframework.test.context.bean.override.mockito.MockitoBean
    SocResourceReadiness resources;

    @org.springframework.test.context.bean.override.mockito.MockitoBean SiemAuthTelemetry telemetry;

    @Test
    void nativeCRSAlertCreatesOneVerifiedAutomaticIPBlock() throws Exception {
        verifiedNativeCRSBlock(true);
    }

    private record NativeBlockFixture(
            String demoId,
            String decisionId,
            org.springframework.security.core.Authentication operator,
            List<SiemElasticGateway.ElasticAlert> alerts) {}

    private NativeBlockFixture verifiedNativeCRSBlock(boolean release) throws Exception {
        org.mockito.Mockito.when(resources.current())
                .thenReturn(
                        new SocResourceReadiness.Readiness(
                                "READY", true, false, "web-8", java.time.Instant.now(), List.of()));
        org.mockito.Mockito.when(telemetry.keyId()).thenReturn("1234567890abcdef");
        var principal = new CurrentUserPrincipal(new User());
        principal.getUser().setId("native-auto-soc");
        principal.getUser().setRole("SOC");
        principal.getUser().setUsername("native_auto_soc");
        var auth =
                new UsernamePasswordAuthenticationToken(
                        principal, null, principal.getAuthorities());
        jdbc.update("UPDATE soc_automation_sessions SET state='STOPPED' WHERE state='ACTIVE'");
        for (var row : rules.list()) {
            publisher.update(row.template());
            rules.refresh(row.ruleId(), mutation(rules.catalog(row.ruleId()).version()), auth);
        }
        var demo =
                automation.start(
                        new SocAutomationService.Start(
                                UUID.randomUUID().toString(),
                                "ENFORCE",
                                "IP_BLOCK",
                                List.of("8.8.4.4"),
                                "Native CRS automatic response fixture"),
                        auth);
        List<String> ids = new ArrayList<>();
        for (int i = 0; i < 3; i++) {
            String id = UUID.randomUUID().toString().replace("-", "");
            ids.add(id);
            String request = UUID.randomUUID().toString().replace("-", "");
            var d = json.createObjectNode();
            d.put("@timestamp", java.time.Instant.now().toString());
            d.putObject("event").put("id", id).put("type", "CRS_SUMMARY").put("action", "OBSERVE");
            d.putObject("service").put("id", "flare-web");
            d.putObject("source").put("ip", "8.8.4.4");
            d.putObject("observer").put("type", "gateway");
            d.putObject("trace").put("id", request);
            d.putObject("http").putObject("request").put("id", request);
            var p = d.putObject("flare").putObject("prevention");
            p.put("provenance", "LIVE_GATEWAY");
            var c = p.putObject("crs");
            c.putArray("families").add("SQLI");
            c.putArray("rule_ids").add(942100);
            c.put("anomaly_score", 5)
                    .put("complete", true)
                    .put("engine", "coraza-3.8.1/crs-4.25.0");
            elastic(
                    "PUT",
                    "/logs-flare.prevention-lab/_create/" + id + "?refresh=wait_for",
                    d.toString());
        }
        String search =
                json.writeValueAsString(
                        Map.of(
                                "size",
                                20,
                                "query",
                                Map.of(
                                        "bool",
                                        Map.of(
                                                "filter",
                                                List.of(
                                                        Map.of(
                                                                "term",
                                                                Map.of(
                                                                        "kibana.alert.rule.rule_id",
                                                                        "flare-lab-crs-sqli")),
                                                        Map.of(
                                                                "terms",
                                                                Map.of("event.id", ids)))))));
        var deadline = System.nanoTime() + Duration.ofSeconds(180).toNanos();
        com.fasterxml.jackson.databind.JsonNode hits = null;
        while (System.nanoTime() < deadline) {
            hits =
                    elastic(
                                    "POST",
                                    "/.alerts-security.alerts-flare-lab/_search?ignore_unavailable=true",
                                    search)
                            .path("hits")
                            .path("hits");
            if (hits.size() >= 3) break;
            Thread.sleep(2000);
        }
        assertThat(hits).isNotNull();
        assertThat(hits.size()).isGreaterThanOrEqualTo(3);
        var alerts = new ArrayList<SiemElasticGateway.ElasticAlert>();
        for (var h : hits) alerts.add(gateway.parseAlert(h));
        ingestion.ingest(alerts);
        automation.tick();
        automation.tick();
        assertThat(
                        jdbc.queryForObject(
                                "SELECT COUNT(*) FROM soc_automation_decisions WHERE session_id=?"
                                        + " AND state='PUBLISHED'",
                                Integer.class,
                                demo.get("id")))
                .as(
                        "Candidate outcomes: %s",
                        jdbc.queryForList(
                                "SELECT rule_id,state,reason,alerted_at FROM"
                                        + " soc_automation_candidates WHERE session_id=?",
                                demo.get("id")))
                .isEqualTo(1);
        assertThat(
                        jdbc.queryForObject(
                                "SELECT COUNT(*) FROM soc_automation_evidence e JOIN"
                                        + " soc_automation_decisions d ON d.id=e.decision_id WHERE"
                                        + " d.session_id=?",
                                Integer.class,
                                demo.get("id")))
                .isEqualTo(3);
        var decision =
                automation.decisions(0, 25, auth).content().stream()
                        .filter(d -> demo.get("id").equals(d.get("session_id")))
                        .findFirst()
                        .orElseThrow();
        var policy =
                jdbc.queryForMap(
                        "SELECT version,checksum FROM siem_prevention_policies WHERE version=?",
                        decision.get("policy_version"));
        prevention.acknowledge(
                ((Number) policy.get("version")).longValue(), policy.get("checksum").toString());
        automation.tick();
        var current = automation.decision(decision.get("id").toString(), auth);
        assertThat(current.get("state")).isEqualTo("ACKNOWLEDGED");
        if (release) {
            automation.release(
                    current.get("id").toString(),
                    new SocAutomationService.Mutation(
                            ((Number) current.get("version")).longValue(),
                            UUID.randomUUID().toString(),
                            "Native fixture release after verified ACK"),
                    auth);
            // Feed the original native alerts again while enforcement remains armed.
            for (int replay = 0; replay < 3; replay++) {
                ingestion.ingest(alerts);
                automation.tick();
            }
            assertThat(jdbc.queryForObject(
                    "SELECT COUNT(*) FROM soc_automation_decisions WHERE session_id=?",
                    Integer.class, demo.get("id"))).isEqualTo(1);
            assertThat(automation.decision(current.get("id").toString(), auth).get("state"))
                    .isEqualTo("RELEASED");
            var active = automation.session(demo.get("id").toString(), auth);
            automation.stop(
                    demo.get("id").toString(),
                    new SocAutomationService.Mutation(
                            ((Number) active.get("version")).longValue(),
                            UUID.randomUUID().toString(),
                            "Native fixture completed safely"),
                    auth);
        }
        return new NativeBlockFixture(
                demo.get("id").toString(), current.get("id").toString(), auth, List.copyOf(alerts));
    }

    @Test
    @org.junit.jupiter.api.Timeout(3900)
    @EnabledIfEnvironmentVariable(named = "SOC_RULE_LIVE_SOAK", matches = "true")
    void oneHourAutomationSoakExpiresWithoutReblockingReplayedEvidence() throws Exception {
        var output = java.nio.file.Path.of(System.getenv("SOC_RULE_LIVE_SOAK_OUTPUT"));
        assertThat(output.toAbsolutePath().normalize().toString())
                .contains("/observability/runtime/soc-demo-native-soak-");
        var fixture = verifiedNativeCRSBlock(false);
        var decision = automation.decision(fixture.decisionId(), fixture.operator());
        var blockExpires = SocValidationService.at(decision, "expires_at");
        var sessionExpires =
                SocValidationService.at(
                        automation.session(fixture.demoId(), fixture.operator()), "expires_at");
        long started = System.nanoTime();
        int cycles = 0;
        boolean sawBlockExpiry = false, sawDemoExpiry = false;
        long minMemory = Long.MAX_VALUE, minDisk = Long.MAX_VALUE, maxHeap = 0;
        var memory = java.lang.management.ManagementFactory.getMemoryMXBean();
        while (true) {
            long available =
                    java.nio.file.Files.readAllLines(java.nio.file.Path.of("/proc/meminfo"))
                            .stream()
                            .filter(line -> line.startsWith("MemAvailable:"))
                            .mapToLong(line -> Long.parseLong(line.split("\\s+")[1]) * 1024)
                            .findFirst()
                            .orElseThrow();
            long disk = java.nio.file.Files.getFileStore(output).getUsableSpace();
            assertThat(available)
                    .as("Host reserve")
                    .isGreaterThanOrEqualTo(2L * 1024 * 1024 * 1024);
            assertThat(disk).as("Disk reserve").isGreaterThanOrEqualTo(30L * 1024 * 1024 * 1024);
            minMemory = Math.min(minMemory, available);
            minDisk = Math.min(minDisk, disk);
            maxHeap = Math.max(maxHeap, memory.getHeapMemoryUsage().getUsed());
            assertThat(elastic("GET", "/_cluster/health", null).path("status").asText())
                    .isIn("green", "yellow");
            assertThat(jdbc.queryForObject("SELECT 1", Integer.class)).isEqualTo(1);
            http.perform(
                            org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get(
                                    "/api/health"))
                    .andExpect(
                            org.springframework.test.web.servlet.result.MockMvcResultMatchers
                                    .status()
                                    .isOk());
            ingestion.ingest(fixture.alerts());
            automation.tick();
            cycles++;
            assertThat(
                            jdbc.queryForObject(
                                    "SELECT COUNT(*) FROM soc_automation_decisions WHERE"
                                            + " session_id=?",
                                    Integer.class,
                                    fixture.demoId()))
                    .isEqualTo(1);
            var now = LocalDateTime.now(ZoneOffset.UTC);
            if (now.isAfter(blockExpires.plusSeconds(10))) {
                assertThat(
                                automation
                                        .decision(fixture.decisionId(), fixture.operator())
                                        .get("state"))
                        .isEqualTo("EXPIRED");
                assertThat(
                                jdbc.queryForObject(
                                        "SELECT COUNT(*) FROM siem_ip_blocks WHERE"
                                                + " ip_address='8.8.4.4' AND revoked_at IS NULL AND"
                                                + " (expires_at IS NULL OR expires_at>?)",
                                        Integer.class,
                                        now))
                        .isZero();
                sawBlockExpiry = true;
            }
            if (now.isAfter(sessionExpires.plusSeconds(10))) {
                assertThat(automation.session(fixture.demoId(), fixture.operator()).get("state"))
                        .isEqualTo("EXPIRED");
                assertThat(automation.status(fixture.operator()).get("mode")).isEqualTo("OFF");
                sawDemoExpiry = true;
            }
            long elapsed =
                    java.util.concurrent.TimeUnit.NANOSECONDS.toSeconds(
                            System.nanoTime() - started);
            var receipt = new LinkedHashMap<String, Object>();
            receipt.put("status", elapsed >= 3600 ? "PASSED" : "RUNNING");
            receipt.put("continuous_seconds", elapsed);
            receipt.put("cycles", cycles);
            receipt.put("block_expired", sawBlockExpiry);
            receipt.put("demo_expired", sawDemoExpiry);
            receipt.put("decisions", 1);
            receipt.put("minimum_host_available_bytes", minMemory);
            receipt.put("minimum_disk_free_bytes", minDisk);
            receipt.put("maximum_jvm_heap_used_bytes", maxHeap);
            receipt.put("gateway_ack", "simulated private fixture acknowledgement");
            receipt.put(
                    "scope",
                    "native ELK and in-process backend; no deployed gateway or desktop soak");
            receipt.put("aws_changed", false);
            var pending = output.resolve("automation-soak.pending.json");
            java.nio.file.Files.writeString(pending, json.writeValueAsString(receipt));
            java.nio.file.Files.move(
                    pending,
                    output.resolve("automation-soak.json"),
                    java.nio.file.StandardCopyOption.REPLACE_EXISTING,
                    java.nio.file.StandardCopyOption.ATOMIC_MOVE);
            if (elapsed >= 3600) break;
            Thread.sleep(Math.min(15000, (3600 - elapsed) * 1000));
        }
        assertThat(cycles).isGreaterThanOrEqualTo(200);
        assertThat(sawBlockExpiry).isTrue();
        assertThat(sawDemoExpiry).isTrue();
    }

    @Autowired SiemPreventionService prevention;

    @Test
    void nativeDecoyAlertRevokesOnlyTheOriginalSourceSessionAutomatically() throws Exception {
        org.mockito.Mockito.when(resources.current())
                .thenReturn(
                        new SocResourceReadiness.Readiness(
                                "READY", true, false, "web-8", java.time.Instant.now(), List.of()));
        org.mockito.Mockito.when(telemetry.keyId()).thenReturn("1234567890abcdef");
        var owner = new User();
        owner.setId("native-auto-soc-session");
        owner.setRole("SOC");
        owner.setUsername("native_auto_soc_session");
        var principal = new CurrentUserPrincipal(owner);
        var operator =
                new UsernamePasswordAuthenticationToken(
                        principal, null, principal.getAuthorities());
        jdbc.update("UPDATE soc_automation_sessions SET state='STOPPED' WHERE state='ACTIVE'");
        for (var row : rules.list()) {
            publisher.update(row.template());
            rules.refresh(row.ruleId(), mutation(rules.catalog(row.ruleId()).version()), operator);
        }
        var a = nativeCustomer("native_a_");
        var b = nativeCustomer("native_b_");
        String a1 =
                authService
                        .login(
                                new com.flarefitness.backend.dto.auth.LoginRequest(
                                        a.getUsername(), "Fixture#12345"),
                                "8.8.8.8",
                                "Chrome/123")
                        .accessToken();
        String a2 =
                authService
                        .login(
                                new com.flarefitness.backend.dto.auth.LoginRequest(
                                        a.getUsername(), "Fixture#12345"),
                                "8.8.8.8",
                                "Chrome/123")
                        .accessToken();
        String b1 =
                authService
                        .login(
                                new com.flarefitness.backend.dto.auth.LoginRequest(
                                        b.getUsername(), "Fixture#12345"),
                                "8.8.8.8",
                                "Chrome/123")
                        .accessToken();
        var demo =
                automation.start(
                        new SocAutomationService.Start(
                                UUID.randomUUID().toString(),
                                "ENFORCE",
                                "AUTO_SESSION_REVOKE",
                                List.of("8.8.8.8"),
                                "Native exact-session automatic response acceptance"),
                        operator);
        http.perform(
                        org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get(
                                        "/api/demo/decoy-admin-backup")
                                .with(
                                        request -> {
                                            request.setRemoteAddr("8.8.8.8");
                                            return request;
                                        })
                                .header("Authorization", "Bearer " + a1))
                .andExpect(
                        org.springframework.test.web.servlet.result.MockMvcResultMatchers.status()
                                .isNotFound());
        var event =
                events.findAll().stream()
                        .filter(
                                e ->
                                        "DECOY_ACCESS".equals(e.getAction())
                                                && a.getId().equals(e.getActorUserId()))
                        .findFirst()
                        .orElseThrow();
        String document =
                org.springframework.test.util.ReflectionTestUtils.invokeMethod(
                        exporter, "asJson", event);
        elastic(
                "PUT",
                "/logs-flare.security-lab/_create/" + event.getId() + "?refresh=wait_for",
                document);
        String search =
                json.writeValueAsString(
                        Map.of(
                                "size",
                                10,
                                "query",
                                Map.of(
                                        "bool",
                                        Map.of(
                                                "filter",
                                                List.of(
                                                        Map.of(
                                                                "term",
                                                                Map.of(
                                                                        "kibana.alert.rule.rule_id",
                                                                        SocDecoyLineage.RULE)),
                                                        Map.of(
                                                                "term",
                                                                Map.of(
                                                                        "event.id",
                                                                        event.getId())))))));
        var deadline = System.nanoTime() + Duration.ofSeconds(180).toNanos();
        com.fasterxml.jackson.databind.JsonNode hits = null;
        while (System.nanoTime() < deadline) {
            hits =
                    elastic(
                                    "POST",
                                    "/.alerts-security.alerts-flare-lab/_search?ignore_unavailable=true",
                                    search)
                            .path("hits")
                            .path("hits");
            if (!hits.isEmpty()) break;
            Thread.sleep(2000);
        }
        assertThat(hits).isNotNull();
        assertThat(hits.size()).isGreaterThan(0);
        ingestion.ingest(List.of(gateway.parseAlert(hits.get(0))));
        automation.tick();
        assertThat(
                        jdbc.queryForObject(
                                "SELECT COUNT(*) FROM soc_automation_decisions WHERE session_id=?"
                                        + " AND action='REVOKE_SESSION' AND state='APPLIED'",
                                Integer.class,
                                demo.get("id")))
                .as(
                        "Candidate outcomes: %s",
                        jdbc.queryForList(
                                "SELECT state,reason FROM soc_automation_candidates WHERE"
                                        + " session_id=?",
                                demo.get("id")))
                .isEqualTo(1);
        for (var test : List.of(Map.entry(a1, 401), Map.entry(a2, 200), Map.entry(b1, 200)))
            http.perform(
                            org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get(
                                            "/api/auth/me")
                                    .header("Authorization", "Bearer " + test.getKey()))
                    .andExpect(
                            org.springframework.test.web.servlet.result.MockMvcResultMatchers
                                    .status()
                                    .is(test.getValue()));
        var current = automation.session(demo.get("id").toString(), operator);
        automation.stop(
                demo.get("id").toString(),
                new SocAutomationService.Mutation(
                        ((Number) current.get("version")).longValue(),
                        UUID.randomUUID().toString(),
                        "Native single-session fixture complete"),
                operator);
    }

    private User nativeCustomer(String prefix) {
        var user = new User();
        user.setId(UUID.randomUUID().toString());
        user.setUsername(prefix + UUID.randomUUID());
        user.setRole("CUSTOMER");
        user.setPassword(passwords.encode("Fixture#12345"));
        user.setHoTen("Native session fixture");
        user.setStatus("Hoat dong");
        user.setCreatedAt(LocalDateTime.now(ZoneOffset.UTC));
        return users.saveAndFlush(user);
    }
}
