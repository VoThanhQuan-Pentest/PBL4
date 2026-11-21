package com.flarefitness.backend.service.siem;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;

import com.fasterxml.jackson.databind.*;
import com.fasterxml.jackson.databind.node.*;
import com.flarefitness.backend.repository.siem.SiemSecurityEventRepository;

import org.junit.jupiter.api.*;

import java.time.*;
import java.util.*;

class SocAutomationEvidenceTest {
    final ObjectMapper json = new ObjectMapper();
    final SiemElasticGateway elastic = mock(SiemElasticGateway.class);
    final SiemSecurityEventRepository events = mock(SiemSecurityEventRepository.class);
    final SocAutomationEvidence evidence = new SocAutomationEvidence(elastic, events);
    final LocalDateTime now = LocalDateTime.now(ZoneOffset.UTC).withNano(0);

    JsonNode frozen(String rule) {
        try (var input = getClass().getResourceAsStream("/soc/demo-rules.ndjson")) {
            for (String line : new String(input.readAllBytes()).split("\n")) {
                var node = json.readTree(line);
                if (rule.equals(node.path("rule_id").asText()))
                    return json.createObjectNode().set("definition", node);
            }
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
        throw new IllegalArgumentException();
    }

    ObjectNode source(String request, String path, int status) {
        var doc = json.createObjectNode();
        doc.put("@timestamp", now.minusSeconds(1).atOffset(ZoneOffset.UTC).toString());
        doc.putObject("service").put("id", "flare-web");
        doc.putObject("source").put("ip", "8.8.8.8");
        doc.putObject("observer").put("type", "nginx");
        doc.putObject("trace").put("id", request);
        doc.putObject("url").put("path", path);
        doc.putObject("http").putObject("response").put("status_code", status);
        return doc;
    }

    JsonNode response(String dataset, List<ObjectNode> docs) {
        var root = json.createObjectNode();
        var h = root.putObject("hits");
        h.putObject("total").put("value", docs.size()).put("relation", "eq");
        var values = h.putArray("hits");
        for (int i = 0; i < docs.size(); i++)
            values.addObject()
                    .put("_index", ".ds-logs-" + dataset + "-lab-2026.11.15-000001")
                    .put("_id", "doc-" + i)
                    .set("_source", docs.get(i));
        return root;
    }

    @Test
    void scanRequiresDistinctRequestsAndPathsEvenIfElasticClaimsThreshold() {
        var docs = new ArrayList<ObjectNode>();
        for (int i = 0; i < 6; i++) docs.add(source("request-" + i, "/missing-" + (i % 4), 404));
        when(elastic.automationSearch(anyString(), anyMap()))
                .thenReturn(response("nginx.access", docs));
        assertThat(
                        evidence.verify(
                                        "flare-lab-web-scan-404",
                                        "8.8.8.8",
                                        frozen("flare-lab-web-scan-404"),
                                        json.createObjectNode(),
                                        now.minusMinutes(1),
                                        now)
                                .sources())
                .hasSize(6);
        for (var d : docs) d.withObject("url").put("path", "/same");
        when(elastic.automationSearch(anyString(), anyMap()))
                .thenReturn(response("nginx.access", docs));
        assertThatThrownBy(
                        () ->
                                evidence.verify(
                                        "flare-lab-web-scan-404",
                                        "8.8.8.8",
                                        frozen("flare-lab-web-scan-404"),
                                        json.createObjectNode(),
                                        now.minusMinutes(1),
                                        now))
                .hasMessage("BELOW_RESPONSE_THRESHOLD");
    }

    @Test
    void oneRequestWithSeveralCRSDocumentsNeverBecomesThreeRequests() {
        var docs = new ArrayList<ObjectNode>();
        for (int i = 0; i < 3; i++) {
            var d = source("same-request", "/api/demo/validation-probe", 200);
            var crs = d.putObject("flare").putObject("prevention").putObject("crs");
            d.withObject("observer").put("type", "gateway");
            d.putObject("event").put("type", "CRS_SUMMARY").put("action", "OBSERVE");
            d.withObject("flare").withObject("prevention").put("provenance", "LIVE_GATEWAY");
            crs.putArray("families").add("SQLI");
            crs.put("anomaly_score", 5);
            crs.put("complete", true).put("engine", "coraza-3.8.1/crs-4.25.0");
            crs.putArray("rule_ids").add(942100);
            docs.add(d);
        }
        when(elastic.automationSearch(anyString(), anyMap()))
                .thenReturn(response("flare.prevention", docs));
        var ctx =
                json.createObjectNode()
                        .put("source_document_id", "doc-0")
                        .put("source_index", ".ds-logs-flare.prevention-lab-2026.11.15-000001");
        assertThatThrownBy(
                        () ->
                                evidence.verify(
                                        "flare-lab-crs-sqli",
                                        "8.8.8.8",
                                        frozen("flare-lab-crs-sqli"),
                                        ctx,
                                        now.minusMinutes(1),
                                        now))
                .hasMessage("BELOW_RESPONSE_THRESHOLD");
        for (int i = 0; i < 3; i++) docs.get(i).withObject("trace").put("id", "request-" + i);
        when(elastic.automationSearch(anyString(), anyMap()))
                .thenReturn(response("flare.prevention", docs));
        assertThat(
                        evidence.verify(
                                        "flare-lab-crs-sqli",
                                        "8.8.8.8",
                                        frozen("flare-lab-crs-sqli"),
                                        ctx,
                                        now.minusMinutes(1),
                                        now)
                                .sources())
                .hasSize(3);
    }

    @Test
    void sourceOverflowAndForeignIndexCannotEnforce() {
        var result = (ObjectNode) response("nginx.access", List.of());
        result.withObject("hits").withObject("total").put("value", 501);
        when(elastic.automationSearch(anyString(), anyMap())).thenReturn(result);
        assertThatThrownBy(
                        () ->
                                evidence.verify(
                                        "flare-lab-high-request-rate",
                                        "8.8.8.8",
                                        frozen("flare-lab-high-request-rate"),
                                        json.createObjectNode(),
                                        now.minusMinutes(1),
                                        now))
                .hasMessage("SOURCE_LIMIT_EXCEEDED");
        var foreign = (ObjectNode) response("nginx.access", List.of(source("request-0", "/", 200)));
        ((ObjectNode) foreign.at("/hits/hits/0")).put("_index", "untrusted");
        when(elastic.automationSearch(anyString(), anyMap())).thenReturn(foreign);
        assertThatThrownBy(
                        () ->
                                evidence.verify(
                                        "flare-lab-high-request-rate",
                                        "8.8.8.8",
                                        frozen("flare-lab-high-request-rate"),
                                        json.createObjectNode(),
                                        now.minusMinutes(1),
                                        now))
                .hasMessage("SOURCE_IDENTITY_INVALID");
    }

    @Test
    void alertOnlyRulesCannotBlockAndCanonicalChangesAreRejected() {
        assertThatThrownBy(
                        () ->
                                evidence.verify(
                                        "flare-lab-server-errors",
                                        "8.8.8.8",
                                        frozen("flare-lab-server-errors"),
                                        json.createObjectNode(),
                                        now.minusMinutes(1),
                                        now))
                .hasMessage("ALERT_ONLY_RULE");
        var d = (ObjectNode) frozen("flare-lab-web-scan-404").path("definition");
        assertThat(SocAutomationService.canonical(d, d)).isTrue();
        var changed = d.deepCopy();
        changed.put("query", "*");
        assertThat(SocAutomationService.canonical(changed, d)).isFalse();
    }

    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.CsvSource({
        "high-request-rate,59,false", "high-request-rate,60,true", "high-request-rate,61,true",
        "web-scan-404,5,false", "web-scan-404,6,true", "web-scan-404,7,true",
        "sensitive-paths,2,false", "sensitive-paths,3,true", "sensitive-paths,4,true",
        "crs-sqli,2,false", "crs-sqli,3,true", "crs-sqli,4,true",
        "crs-xss,2,false", "crs-xss,3,true", "crs-xss,4,true",
        "crs-traversal,2,false", "crs-traversal,3,true", "crs-traversal,4,true",
        "auth-bruteforce,4,false", "auth-bruteforce,5,true", "auth-bruteforce,6,true",
        "auth-spraying,5,false", "auth-spraying,6,true", "auth-spraying,7,true"
    })
    void everyAutomaticIpThresholdHasBelowExactAndAboveCases(
            String suffix, int count, boolean eligible) {
        String rule = "flare-lab-" + suffix,
                dataset =
                        suffix.startsWith("crs-")
                                ? "flare.prevention"
                                : suffix.startsWith("auth-") ? "flare.security" : "nginx.access";
        var docs = new ArrayList<ObjectNode>();
        for (int i = 0; i < count; i++) {
            String path =
                    suffix.equals("sensitive-paths")
                            ? (i % 2 == 0 ? "/.env" : "/.git/config")
                            : "/missing-" + (i % 4);
            var d = source("request-" + i, path, suffix.equals("web-scan-404") ? 404 : 200);
            if (suffix.startsWith("crs-")) {
                String family =
                        suffix.equals("crs-sqli")
                                ? "SQLI"
                                : suffix.equals("crs-xss") ? "XSS" : "TRAVERSAL";
                int id =
                        suffix.equals("crs-sqli")
                                ? 942100
                                : suffix.equals("crs-xss") ? 941100 : 930100;
                d.withObject("observer").put("type", "gateway");
                d.putObject("event").put("type", "CRS_SUMMARY").put("action", "OBSERVE");
                var p = d.putObject("flare").putObject("prevention");
                p.put("provenance", "LIVE_GATEWAY");
                var c = p.putObject("crs");
                c.put("complete", true)
                        .put("anomaly_score", 5)
                        .put("engine", "coraza-3.8.1/crs-4.25.0");
                c.putArray("rule_ids").add(id);
                c.putArray("families").add(family);
            }
            if (suffix.startsWith("auth-")) {
                d.withObject("observer").put("type", "backend");
                String id = "doc-" + i,
                        target =
                                String.format(
                                        "%064x", suffix.equals("auth-bruteforce") ? 1 : i % 3 + 1);
                d.putObject("event").put("id", id).put("action", "LOGIN").put("outcome", "FAILURE");
                d.putObject("flare")
                        .putObject("auth")
                        .put("target_fingerprint", target)
                        .put("fingerprint_key_id", "1234567890abcdef");
                var event = new com.flarefitness.backend.entity.siem.SiemSecurityEvent();
                event.setId(id);
                event.setTraceId("request-" + i);
                event.setSourceIp("8.8.8.8");
                event.setEventTimestamp(now.minusSeconds(1));
                event.setAction("LOGIN");
                event.setOutcome("FAILURE");
                event.setAuthTargetFingerprint(target);
                event.setFingerprintKeyId("1234567890abcdef");
                when(events.findById(id)).thenReturn(Optional.of(event));
            }
            docs.add(d);
        }
        when(elastic.automationSearch(anyString(), anyMap())).thenReturn(response(dataset, docs));
        var context =
                json.createObjectNode()
                        .put("source_document_id", "doc-0")
                        .put("source_index", ".ds-logs-" + dataset + "-lab-2026.11.15-000001");
        var terms = context.putArray("threshold_terms");
        terms.addObject()
                .put("field", "flare.auth.fingerprint_key_id")
                .put("value", "1234567890abcdef");
        terms.addObject()
                .put("field", "flare.auth.target_fingerprint")
                .put("value", String.format("%064x", 1));
        if (eligible)
            assertThat(
                            evidence.verify(
                                            rule,
                                            "8.8.8.8",
                                            frozen(rule),
                                            context,
                                            now.minusMinutes(1),
                                            now)
                                    .sources())
                    .hasSize(count);
        else
            assertThatThrownBy(
                            () ->
                                    evidence.verify(
                                            rule,
                                            "8.8.8.8",
                                            frozen(rule),
                                            context,
                                            now.minusMinutes(1),
                                            now))
                    .isInstanceOf(com.flarefitness.backend.exception.ConflictException.class);
    }

    @Test
    void armingAllowsBoundedCountTuningButCannotChangeTemplateLogic() {
        var template = (ObjectNode) frozen("flare-lab-web-scan-404").path("definition");
        var tuned = template.deepCopy();
        ((ObjectNode) tuned.path("threshold")).put("value", 8);
        ((ObjectNode) tuned.path("threshold").path("cardinality").get(0)).put("value", 6);
        assertThat(SocAutomationService.reviewed(tuned, template)).isTrue();
        assertThat(SocAutomationService.canonical(tuned, template)).isFalse();
        tuned.put("max_signals", 100000);
        assertThat(SocAutomationService.reviewed(tuned, template)).isFalse();
        tuned.put("max_signals", 100);
        tuned.put("from", "now-10m");
        assertThat(SocAutomationService.reviewed(tuned, template)).isFalse();
        tuned.put("from", "now-2m");
        tuned.put("query", "*");
        assertThat(SocAutomationService.reviewed(tuned, template)).isFalse();
    }
    @org.junit.jupiter.api.Test
    void durableTimestampMatchesOnlyExactOrKnownLogstashPrecision() {
        var recorded = java.time.LocalDateTime.parse("2026-11-21T04:05:14.695589");
        org.assertj.core.api.Assertions.assertThat(SocAutomationEvidence.matchesSourceTimestamp(
                java.time.LocalDateTime.parse("2026-11-21T04:05:14.695"), recorded)).isTrue();
        org.assertj.core.api.Assertions.assertThat(SocAutomationEvidence.matchesSourceTimestamp(
                recorded, recorded)).isTrue();
        org.assertj.core.api.Assertions.assertThat(SocAutomationEvidence.matchesSourceTimestamp(
                recorded.plusNanos(1_000), recorded)).isFalse();
        org.assertj.core.api.Assertions.assertThat(SocAutomationEvidence.matchesSourceTimestamp(
                java.time.LocalDateTime.parse("2026-11-21T04:05:14.696"), recorded)).isFalse();
    }
}
