package com.flarefitness.backend.service.siem;

import com.fasterxml.jackson.databind.JsonNode;
import com.flarefitness.backend.exception.ConflictException;
import com.flarefitness.backend.repository.siem.SiemSecurityEventRepository;

import org.springframework.stereotype.Service;

import java.time.*;
import java.util.*;

/** Reconstructs owned rule predicates, never executes alert-supplied KQL. */
@Service
public class SocAutomationEvidence {
    public record Source(
            String index, String id, String requestId, LocalDateTime at, JsonNode snapshot) {}

    public record Proof(
            List<Source> sources, String session, String user, int required, String action) {}

    private final SiemElasticGateway elastic;
    private final SiemSecurityEventRepository events;

    public SocAutomationEvidence(SiemElasticGateway elastic, SiemSecurityEventRepository events) {
        this.elastic = elastic;
        this.events = events;
    }

    static boolean matchesSourceTimestamp(LocalDateTime observed, LocalDateTime recorded) {
        if (recorded == null) return false;
        // Logstash serializes its timestamp field at millisecond precision.
        return observed.equals(recorded)
                || (observed.getNano() % 1_000_000 == 0
                        && observed.equals(recorded.truncatedTo(java.time.temporal.ChronoUnit.MILLIS)));
    }

    static final Set<String> IP_RULES =
            Set.of(
                    "flare-lab-high-request-rate",
                    "flare-lab-web-scan-404",
                    "flare-lab-auth-bruteforce",
                    "flare-lab-auth-spraying",
                    "flare-lab-crs-sqli",
                    "flare-lab-crs-xss",
                    "flare-lab-crs-traversal",
                    "flare-lab-sensitive-paths");
    static final Set<String> SENSITIVE =
            Set.of("/.env", "/.git/config", "/wp-config.php", "/phpmyadmin/");
    static final Map<String, Set<Integer>> CRS =
            Map.of(
                    "SQLI",
                    Set.of(942100),
                    "XSS",
                    Set.of(941100, 941110),
                    "TRAVERSAL",
                    Set.of(930100, 930110));
    static final Map<String, String> FAMILIES =
            Map.of(
                    "flare-lab-crs-sqli",
                    "SQLI",
                    "flare-lab-crs-xss",
                    "XSS",
                    "flare-lab-crs-traversal",
                    "TRAVERSAL");

    private static Map<String, Object> term(String key, Object value) {
        return Map.of("term", Map.of(key, value));
    }

    static JsonNode field(JsonNode node, String name) {
        var v = node.get(name);
        return v != null ? v : node.at("/" + name.replace('.', '/'));
    }

    static String text(JsonNode node, String name) {
        return field(node, name).asText("");
    }

    public Proof verify(
            String rule,
            String ip,
            JsonNode frozen,
            JsonNode context,
            LocalDateTime armed,
            LocalDateTime alerted) {
        boolean decoy = SocDecoyLineage.RULE.equals(rule);
        if (!IP_RULES.contains(rule) && !decoy) throw new ConflictException("ALERT_ONLY_RULE");
        var def = frozen.path("definition");
        int minutes =
                Integer.parseInt(def.path("from").asText().replace("now-", "").replace("m", ""));
        if (minutes < 1 || minutes > 10) throw new ConflictException("RULE_WINDOW_INVALID");
        LocalDateTime from = alerted.minusMinutes(minutes);
        if (from.isBefore(armed)) from = armed;
        var filters = new ArrayList<Object>();
        filters.add(term("source.ip", ip));
        filters.add(term("service.id", "flare-web"));
        filters.add(
                Map.of(
                        "range",
                        Map.of(
                                "@timestamp",
                                Map.of(
                                        "gte",
                                        from.toInstant(ZoneOffset.UTC).toString(),
                                        "lte",
                                        alerted.toInstant(ZoneOffset.UTC).toString()))));
        String dataset = "nginx.access";
        String family = FAMILIES.get(rule);
        int required = 0;
        int distinct = 0;
        String distinctField = null;
        if (decoy) {
            dataset = "flare.security";
            filters.add(term("event.action", "DECOY_ACCESS"));
            String source = context.path("source_event_id").asText();
            if (!source.matches("[0-9a-f-]{36}"))
                throw new ConflictException("QUERY_ANCESTRY_MISSING");
            filters.add(term("event.id", source));
            required = 1;
        } else if (family != null) {
            dataset = "flare.prevention";
            filters.add(term("event.type", "CRS_SUMMARY"));
            filters.add(term("flare.prevention.crs.families", family));
            filters.add(term("flare.prevention.provenance", "LIVE_GATEWAY"));
            filters.add(term("observer.type", "gateway"));
            filters.add(
                    Map.of(
                            "range",
                            Map.of("flare.prevention.crs.anomaly_score", Map.of("gte", 5))));
            required = 3;
        } else
            switch (rule) {
                case "flare-lab-high-request-rate" -> {
                    required = 60;
                    filters.add(
                            Map.of(
                                    "bool",
                                    Map.of(
                                            "must_not",
                                            List.of(
                                                    Map.of(
                                                            "terms",
                                                            Map.of(
                                                                    "url.path",
                                                                    List.of(
                                                                            "/healthz",
                                                                            "/api/health",
                                                                            "/actuator/health"))),
                                                    Map.of(
                                                            "bool",
                                                            Map.of(
                                                                    "filter",
                                                                    List.of(
                                                                            Map.of(
                                                                                    "wildcard",
                                                                                    Map.of(
                                                                                            "url.path",
                                                                                            "/assets/*")),
                                                                            Map.of(
                                                                                    "range",
                                                                                    Map.of(
                                                                                            "http.response.status_code",
                                                                                            Map.of(
                                                                                                    "lt",
                                                                                                    400))))))))));
                }
                case "flare-lab-web-scan-404" -> {
                    required = 6;
                    distinct = 4;
                    distinctField = "url.path";
                    filters.add(
                            Map.of(
                                    "terms",
                                    Map.of("http.response.status_code", List.of(403, 404))));
                }
                case "flare-lab-sensitive-paths" -> {
                    required = 3;
                    distinct = 2;
                    distinctField = "url.path";
                    filters.add(Map.of("terms", Map.of("url.path", SENSITIVE)));
                }
                case "flare-lab-auth-bruteforce", "flare-lab-auth-spraying" -> {
                    dataset = "flare.security";
                    required = rule.endsWith("bruteforce") ? 5 : 6;
                    filters.add(term("event.action", "LOGIN"));
                    filters.add(term("event.outcome", "FAILURE"));
                    filters.add(term("observer.type", "backend"));
                    var terms = context.path("threshold_terms");
                    String key = null, target = null;
                    for (var t : terms) {
                        if ("flare.auth.fingerprint_key_id".equals(t.path("field").asText()))
                            key = t.path("value").asText();
                        if ("flare.auth.target_fingerprint".equals(t.path("field").asText()))
                            target = t.path("value").asText();
                    }
                    if (key == null || !key.matches("[A-Za-z0-9_-]{1,16}"))
                        throw new ConflictException("TARGET_KEY_MISSING");
                    filters.add(term("flare.auth.fingerprint_key_id", key));
                    if (rule.endsWith("bruteforce")) {
                        if (target == null || !target.matches("[0-9a-f]{64}"))
                            throw new ConflictException("TARGET_MISSING");
                        filters.add(term("flare.auth.target_fingerprint", target));
                    } else {
                        distinct = 3;
                        distinctField = "flare.auth.target_fingerprint";
                    }
                }
                default -> throw new ConflictException("ALERT_ONLY_RULE");
            }
        required = Math.max(required, def.path("threshold").path("value").asInt(1));
        if (distinctField != null) {
            var c = def.path("threshold").path("cardinality");
            if (c.size() == 1) distinct = Math.max(distinct, c.path(0).path("value").asInt());
        }
        // Exceptions are reviewed stored DSL terms, never alert-controlled predicates.
        for (var f : def.path("filters")) filters.add(f);
        var result =
                elastic.automationSearch(
                        dataset, Map.of("query", Map.of("bool", Map.of("filter", filters))));
        if (result.path("timed_out").asBoolean()
                || result.path("_shards").path("failed").asInt() > 0)
            throw new ConflictException("SOURCE_SEARCH_INCOMPLETE");
        var hits = result.path("hits").path("hits");
        if (!hits.isArray()
                || hits.size() > 500
                || !"eq".equals(result.path("hits").path("total").path("relation").asText())
                || result.path("hits").path("total").path("value").asInt() > 500)
            throw new ConflictException("SOURCE_LIMIT_EXCEEDED");
        var accepted = new ArrayList<Source>();
        var requests = new HashSet<String>();
        var values = new HashSet<String>();
        String session = null, user = null;
        for (var hit : hits) {
            var s = hit.path("_source");
            String index = hit.path("_index").asText(), id = hit.path("_id").asText();
            if (!index.matches(
                            "\\.ds-logs-"
                                    + dataset.replace(".", "\\.")
                                    + "-lab-[A-Za-z0-9._-]{1,180}")
                    || id.isBlank()
                    || id.length() > 255
                    || !ip.equals(SiemPreventionService.canonicalPublicIp(text(s, "source.ip")))
                    || !"flare-web".equals(text(s, "service.id")))
                throw new ConflictException("SOURCE_IDENTITY_INVALID");
            LocalDateTime at;
            try {
                at =
                        OffsetDateTime.parse(text(s, "@timestamp"))
                                .atZoneSameInstant(ZoneOffset.UTC)
                                .toLocalDateTime();
            } catch (Exception e) {
                throw new ConflictException("SOURCE_TIME_INVALID");
            }
            if (at.isBefore(from) || at.isAfter(alerted))
                throw new ConflictException("SOURCE_TIME_INVALID");
            String request = text(s, "http.request.id");
            if (request.isEmpty()) request = text(s, "trace.id");
            if (!request.matches("[A-Za-z0-9_-]{8,64}"))
                throw new ConflictException("SOURCE_REQUEST_MISSING");
            if (dataset.equals("nginx.access")) {
                if (!"nginx".equals(text(s, "observer.type")))
                    throw new ConflictException("SOURCE_PROVENANCE_INVALID");
                String path = text(s, "url.path");
                int status = field(s, "http.response.status_code").asInt(-1);
                if (path.isBlank() || path.length() > 2048 || status < 100 || status > 599)
                    throw new ConflictException("SOURCE_FIELDS_INVALID");
                if (rule.endsWith("web-scan-404") && !Set.of(403, 404).contains(status)
                        || rule.endsWith("sensitive-paths") && !SENSITIVE.contains(path)
                        || rule.endsWith("high-request-rate")
                                && (Set.of("/healthz", "/api/health", "/actuator/health")
                                                .contains(path)
                                        || path.startsWith("/assets/") && status < 400))
                    throw new ConflictException("SOURCE_PREDICATE_MISMATCH");
            }
            if (dataset.equals("flare.security")) {
                if (!"backend".equals(text(s, "observer.type")))
                    throw new ConflictException("SOURCE_PROVENANCE_INVALID");
                var event =
                        events.findById(text(s, "event.id"))
                                .orElseThrow(() -> new ConflictException("SOURCE_EVENT_MISSING"));
                if (!id.equals(event.getId())
                        || !ip.equals(SiemPreventionService.canonicalPublicIp(event.getSourceIp()))
                        || !matchesSourceTimestamp(at, event.getEventTimestamp())
                        || !request.equals(event.getTraceId())
                        || !text(s, "event.action").equals(event.getAction())
                        || !text(s, "event.outcome").equals(event.getOutcome()))
                    throw new ConflictException("SOURCE_EVENT_MISMATCH");
                if (decoy
                        && (!"DECOY_ACCESS".equals(event.getAction())
                                || !"GET".equals(event.getHttpMethod())
                                || !Integer.valueOf(404).equals(event.getHttpStatus())
                                || !"demo_decoy".equals(event.getRouteGroup())
                                || !Objects.equals(event.getDecoyId(), field(s, "flare.decoy_id").asText(null))
                                || (event.getDecoyId() != null && !Set.of("ADMIN_BACKUP", "SERVER_CONFIG", "INTERNAL_EXPORT").contains(event.getDecoyId()))))
                    throw new ConflictException("SOURCE_PREDICATE_MISMATCH");
                if (!decoy
                        && (!"LOGIN".equals(event.getAction())
                                || !"FAILURE".equals(event.getOutcome())))
                    throw new ConflictException("SOURCE_PREDICATE_MISMATCH");
                if (decoy) {
                    if (!"AUTHENTICATED".equals(event.getSourceIdentityKind())
                            || event.getActorUserId() == null
                            || event.getSourceSessionId() == null)
                        throw new ConflictException("NO_SOURCE_SESSION");
                    String sourceId = context.path("source_event_id").asText();
                    if (!event.getId().equals(sourceId)) continue;
                    session = event.getSourceSessionId();
                    user = event.getActorUserId();
                } else if (!Objects.equals(
                                event.getAuthTargetFingerprint(),
                                text(s, "flare.auth.target_fingerprint"))
                        || !Objects.equals(
                                event.getFingerprintKeyId(),
                                text(s, "flare.auth.fingerprint_key_id")))
                    throw new ConflictException("SOURCE_TARGET_MISMATCH");
            }
            if (family != null) {
                var c = field(s, "flare.prevention.crs");
                boolean matched = false;
                for (var f : c.path("families")) if (family.equals(f.asText())) matched = true;
                if (!"gateway".equals(text(s, "observer.type"))
                        || !"LIVE_GATEWAY".equals(text(s, "flare.prevention.provenance"))
                        || !"CRS_SUMMARY".equals(text(s, "event.type"))
                        || !"OBSERVE".equals(text(s, "event.action"))
                        || c.path("anomaly_score").asInt() < 5
                        || !matched) throw new ConflictException("SOURCE_PREDICATE_MISMATCH");
                boolean allowed = false;
                for (var v : c.path("rule_ids"))
                    if (CRS.get(family).contains(v.asInt())) allowed = true;
                if (!c.path("complete").asBoolean()
                        || !"coraza-3.8.1/crs-4.25.0".equals(c.path("engine").asText())
                        || !allowed) continue;
            }
            if (!requests.add(request)) continue;
            if (distinctField != null) {
                String value = text(s, distinctField);
                if (!value.isBlank()) values.add(value);
            }
            accepted.add(new Source(index, id, request, at, s));
        }
        if (family != null || decoy) {
            String source = context.path("source_document_id").asText(),
                    index = context.path("source_index").asText();
            if (accepted.stream().noneMatch(e -> e.id().equals(source) && e.index().equals(index)))
                throw new ConflictException("QUERY_ANCESTRY_MISSING");
        }
        if (accepted.size() < required || values.size() < distinct)
            throw new ConflictException("BELOW_RESPONSE_THRESHOLD");
        return new Proof(
                List.copyOf(accepted),
                session,
                user,
                required,
                decoy ? "REVOKE_SESSION" : "BLOCK_IP");
    }
}
