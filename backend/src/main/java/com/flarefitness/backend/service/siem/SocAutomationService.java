package com.flarefitness.backend.service.siem;

import com.fasterxml.jackson.databind.*;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.flarefitness.backend.exception.*;
import com.flarefitness.backend.security.AuthSessionRegistry;

import jakarta.validation.constraints.*;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.*;
import java.util.*;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * One explicitly armed demo; the existing durable IP policy remains the only enforcement authority.
 */
@Service
public class SocAutomationService {
    public record Start(
            @NotBlank @Pattern(regexp = "[A-Za-z0-9_-]{8,64}") String requestId,
            @NotBlank @Pattern(regexp = "OBSERVE|ENFORCE") String mode,
            @NotBlank @Pattern(regexp = "IP_BLOCK|AUTO_SESSION_REVOKE|MANUAL_SESSION_REVOKE")
                    String scenario,
            @NotEmpty @Size(max = 5) List<@NotBlank String> ips,
            @NotBlank @Size(min = 10, max = 2000) String reason) {}

    public record Mutation(
            @NotNull @Min(0) Long expectedVersion,
            @NotBlank @Pattern(regexp = "[A-Za-z0-9_-]{8,64}") String requestId,
            @NotBlank @Size(min = 10, max = 2000) String reason) {}

    public record Page(List<Map<String, Object>> content, int page, int size, long total) {}

    private final JdbcTemplate jdbc;
    private final ObjectMapper json;
    private final SocRuleService rules;
    private final SocRulePublisher publisher;
    private final SocAutomationEvidence evidence;
    private final SocResourceReadiness resources;
    private final SiemPreventionService prevention;
    private final AuthSessionRegistry sessions;
    private final SocChangeFeed changes;
    private final TransactionTemplate transactions;
    private final boolean enabled;
    private final Set<String> protectedIps;
    @org.springframework.beans.factory.annotation.Autowired private SiemAuthTelemetry authTelemetry;
    private final AtomicBoolean busy = new AtomicBoolean();

    public SocAutomationService(
            JdbcTemplate jdbc,
            ObjectMapper json,
            SocRuleService rules,
            SocRulePublisher publisher,
            SocAutomationEvidence evidence,
            SocResourceReadiness resources,
            SiemPreventionService prevention,
            AuthSessionRegistry sessions,
            SocChangeFeed changes,
            PlatformTransactionManager manager,
            @Value("${soc.automation.enabled:false}") boolean enabled,
            @Value("${siem.prevention.protected-ips:}") String exclusions) {
        this.jdbc = jdbc;
        this.json = json;
        this.rules = rules;
        this.publisher = publisher;
        this.evidence = evidence;
        this.resources = resources;
        this.prevention = prevention;
        this.sessions = sessions;
        this.changes = changes;
        this.transactions = new TransactionTemplate(manager);
        this.enabled = enabled;
        var ips = new HashSet<String>();
        for (String value : exclusions.split(",")) if (!value.isBlank()) ips.add(numericIp(value));
        this.protectedIps = Set.copyOf(ips);
    }

    static LocalDateTime now() {
        return LocalDateTime.now(ZoneOffset.UTC);
    }

    private static String numericIp(String input) {
        if (input == null
                || !input.trim().matches("[0-9a-fA-F:.]{2,45}")
                || !input.contains(":") && !input.trim().matches("(?:[0-9]{1,3}\\.){3}[0-9]{1,3}"))
            throw new BadRequestException("Numeric IP required.");
        try {
            return java.net.InetAddress.getByName(input.trim()).getHostAddress();
        } catch (Exception e) {
            throw new BadRequestException("Invalid numeric IP.");
        }
    }

    public boolean enabled() {
        return enabled;
    }

    private void requireEnabled() {
        if (!enabled) throw new ResourceNotFoundException("Automation disabled.");
    }

    private void lock() {
        jdbc.update("UPDATE siem_prevention_policy_lock SET id=id WHERE id=1");
        jdbc.update("UPDATE soc_automation_lock SET id=id WHERE id=1");
    }

    String encode(Object input) {
        try {
            return json.writeValueAsString(input);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    JsonNode parse(Object input) {
        try {
            return json.readTree(input.toString());
        } catch (Exception e) {
            throw new IllegalStateException("Stored automation data invalid.");
        }
    }

    static String hash(String value) {
        return SocValidationNonce.hash(value);
    }

    public Map<String, Object> status(Authentication auth) {
        SiemDesktopV2Service.actor(auth);
        var active =
                rows(
                        "SELECT * FROM soc_automation_sessions WHERE state='ACTIVE' AND"
                                + " expires_at>? ORDER BY created_at DESC LIMIT 1",
                        now());
        return Map.of(
                "enabled",
                enabled,
                "mode",
                active.isEmpty() ? "OFF" : active.getFirst().get("mode"),
                "active",
                active.isEmpty() ? Map.of() : active.getFirst(),
                "recent_candidates",
                rows(
                        "SELECT rule_id,state,reason,created_at FROM soc_automation_candidates"
                                + " ORDER BY created_at DESC LIMIT 25"));
    }

    public Map<String, Object> incident(String id, Authentication auth) {
        SiemDesktopV2Service.actor(auth);
        return Map.of(
                "decisions",
                rows(
                        "SELECT"
                            + " id,action,target,target_type,state,reason,expires_at,policy_version,created_at"
                            + " FROM soc_automation_decisions WHERE incident_id=? ORDER BY"
                            + " created_at DESC LIMIT 25",
                        id),
                "candidates",
                rows(
                        "SELECT rule_id,state,reason FROM soc_automation_candidates WHERE"
                                + " incident_id=? ORDER BY created_at DESC LIMIT 25",
                        id));
    }

    public Page decisions(int page, int size, Authentication auth) {
        SiemDesktopV2Service.actor(auth);
        if (page < 0 || size < 1 || size > 100)
            throw new BadRequestException("Invalid decision page.");
        return new Page(
                rows(
                        "SELECT d.*, 'SYSTEM' AS actor_type FROM soc_automation_decisions d ORDER"
                                + " BY created_at DESC,id LIMIT ? OFFSET ?",
                        size,
                        (long) page * size),
                page,
                size,
                jdbc.queryForObject("SELECT COUNT(*) FROM soc_automation_decisions", Long.class));
    }

    public Map<String, Object> session(String id, Authentication auth) {
        SiemDesktopV2Service.actor(auth);
        var result = rows("SELECT * FROM soc_automation_sessions WHERE id=?", id);
        if (result.isEmpty()) throw new ResourceNotFoundException("Demo not found.");
        return result.getFirst();
    }

    public Map<String, Object> lookup(String request, Authentication auth) {
        String actor = SiemDesktopV2Service.actor(auth);
        var result =
                rows(
                        "SELECT result_id FROM soc_automation_mutations WHERE actor_id=? AND"
                                + " request_id=?",
                        actor,
                        request);
        if (result.isEmpty()) throw new ResourceNotFoundException("Operation not found.");
        String id = result.getFirst().get("result_id").toString();
        if (id.startsWith("auto-demo-")) return session(id, auth);
        return decision(id, auth);
    }

    public Map<String, Object> decision(String id, Authentication auth) {
        SiemDesktopV2Service.actor(auth);
        var result =
                rows(
                        "SELECT d.*, 'SYSTEM' AS actor_type FROM soc_automation_decisions d WHERE"
                                + " id=?",
                        id);
        if (result.isEmpty()) throw new ResourceNotFoundException("Decision not found.");
        var value = new LinkedHashMap<>(result.getFirst());
        value.put(
                "evidence",
                rows(
                        "SELECT"
                            + " source_index,source_document_id,request_id,occurred_at,snapshot_json"
                            + " FROM soc_automation_evidence WHERE decision_id=? ORDER BY ordinal"
                            + " LIMIT 500",
                        id));
        return value;
    }

    private Map<String, Object> replay(
            String actor, String request, String payload, Authentication auth) {
        var rows =
                rows(
                        "SELECT operation_hash,result_id FROM soc_automation_mutations WHERE"
                                + " actor_id=? AND request_id=?",
                        actor,
                        request);
        if (rows.isEmpty()) return null;
        if (!hash(payload).equals(rows.getFirst().get("operation_hash")))
            throw new ConflictException("Request ID reused.");
        String id = rows.getFirst().get("result_id").toString();
        return id.startsWith("auto-demo-") ? session(id, auth) : decision(id, auth);
    }

    private void remember(String actor, String request, String payload, String id) {
        jdbc.update(
                "INSERT INTO soc_automation_mutations(actor_id,request_id,operation_hash,result_id)"
                        + " VALUES (?,?,?,?)",
                actor,
                request,
                hash(payload),
                id);
    }

    public Map<String, Object> start(Start input, Authentication auth) {
        requireEnabled();
        String actor = SiemDesktopV2Service.actor(auth);
        SiemDesktopV2Service.reason(input.reason());
        String payload = "START:" + encode(input);
        var prior = replay(actor, input.requestId(), payload, auth);
        if (prior != null) return prior;
        if (!resources.current().canStart()) throw new ConflictException("RESOURCE_UNAVAILABLE");
        if (!publisher.enabled()) throw new ConflictException("Rule publisher unavailable.");
        if (input.scenario().contains("SESSION") && !sessions.available())
            throw new ConflictException("Session enforcement unavailable.");
        var targets = new TreeSet<String>();
        for (String value : input.ips()) {
            String ip = SiemPreventionService.canonicalPublicIp(value);
            if (protectedIps.contains(ip))
                throw new ConflictException("Protected IP cannot be armed.");
            targets.add(ip);
        }
        if (authTelemetry.keyId() == null)
            throw new ConflictException("Authentication fingerprint coverage missing.");
        var revisions = json.createObjectNode();
        for (var rule : rules.list()) {
            JsonNode live = publisher.read(rule.ruleId());
            JsonNode def = rule.activeDefinition();
            if (def == null
                    || !reviewed(def, rule.template())
                    || !canonical(live, def)
                    || live.path("revision").asLong(-1) < 0
                    || !def.path("enabled").asBoolean())
                throw new ConflictException(
                        "Refresh, review and publish all demo templates before arming.");
            revisions
                    .putObject(rule.ruleId())
                    .put("revision", live.path("revision").asLong())
                    .put("catalogRevision", rule.activeRevision())
                    .set("definition", def);
        }
        // A retired broad heuristic must be explicitly disabled, retaining its revision history.
        try {
            var retired = publisher.read("flare-lab-high-web-heuristic");
            if (retired.path("enabled").asBoolean())
                throw new ConflictException(
                        "Disable the retired broad web heuristic before arming.");
        } catch (ServiceUnavailableException missing) {
            if (!missing.getMessage().contains("404")) throw missing;
        }
        return transactions.execute(
                status -> {
                    lock();
                    var again = replay(actor, input.requestId(), payload, auth);
                    if (again != null) return again;
                    jdbc.update(
                            "UPDATE soc_automation_sessions SET state='EXPIRED',version=version+1"
                                    + " WHERE state='ACTIVE' AND expires_at<=?",
                            now());
                    if (jdbc.queryForObject(
                                    "SELECT COUNT(*) FROM soc_automation_sessions WHERE"
                                            + " state='ACTIVE'",
                                    Integer.class)
                            > 0) throw new ConflictException("A demo is already active.");
                    String id = "auto-demo-" + UUID.randomUUID();
                    var at = now();
                    jdbc.update(
                            "INSERT INTO"
                                + " soc_automation_sessions(id,request_id,creator_id,mode,scenario,state,targets_json,revisions_json,reason,created_at,expires_at)"
                                + " VALUES (?,?,?,?,?,'ACTIVE',?,?,?,?,?)",
                            id,
                            input.requestId(),
                            actor,
                            input.mode(),
                            input.scenario(),
                            encode(targets),
                            encode(revisions),
                            input.reason().trim(),
                            at,
                            at.plusMinutes(30));
                    remember(actor, input.requestId(), payload, id);
                    changes.record("AUTOMATION", id, 0);
                    return session(id, auth);
                });
    }

    /**
     * Reviewed template logic stays fixed; bounded count/cardinality tuning may make response
     * stricter.
     */
    static boolean reviewed(JsonNode definition, JsonNode template) {
        if (!definition.isObject()) return false;
        var copy = ((ObjectNode) definition).deepCopy();
        String window = copy.path("from").asText();
        String maxWindow = template.path("from").asText();
        if (!window.matches("now-[1-9][0-9]?m")) return false;
        int minutes = Integer.parseInt(window.substring(4, window.length() - 1));
        int max = Integer.parseInt(maxWindow.substring(4, maxWindow.length() - 1));
        if (minutes > max) return false;
        copy.set("from", template.path("from"));
        if (template.path("threshold").has("value")) {
            var value = copy.path("threshold").path("value");
            if (!value.isIntegralNumber() || value.asInt() < 1 || value.asInt() > 500) return false;
            if (!SocRuleService.cardinalityShape(copy, template)) return false;
            ((ObjectNode) copy.path("threshold"))
                    .set("value", template.path("threshold").path("value"));
            var cardinal = copy.path("threshold").path("cardinality");
            if (cardinal.size() == 1) {
                if (cardinal.path(0).path("value").asInt() > 500) return false;
                ((ObjectNode) cardinal.path(0))
                        .set(
                                "value",
                                template.path("threshold")
                                        .path("cardinality")
                                        .path(0)
                                        .path("value"));
            }
        }
        return canonical(copy, template);
    }

    static boolean canonical(JsonNode actual, JsonNode template) {
        for (String key :
                List.of(
                        "query",
                        "index",
                        "type",
                        "language",
                        "from",
                        "interval",
                        "enabled",
                        "max_signals"))
            if (!actual.path(key).equals(template.path(key))) return false;
        if (actual.has("threshold") || template.has("threshold")) {
            for (String key : List.of("field", "value"))
                if (!actual.path("threshold")
                        .path(key)
                        .equals(template.path("threshold").path(key))) return false;
            var a = actual.path("threshold").path("cardinality");
            var b = template.path("threshold").path("cardinality");
            if (!(a.isEmpty() && b.isEmpty()) && !a.equals(b)) return false;
        }
        return actual.path("filters").isEmpty()
                && actual.path("actions").isEmpty()
                && (!actual.has("to") || "now".equals(actual.path("to").asText()));
    }

    public Map<String, Object> stop(String id, Mutation input, Authentication auth) {
        return mutate(
                id,
                input,
                auth,
                "STOP",
                () -> {
                    var s = session(id, auth);
                    if (((Number) s.get("version")).longValue() != input.expectedVersion())
                        throw new ConflictException("Demo changed.");
                    jdbc.update(
                            "UPDATE soc_automation_sessions SET"
                                    + " state='STOPPED',stopped_at=?,version=version+1 WHERE id=?",
                            now(),
                            id);
                    changes.record("AUTOMATION", id, input.expectedVersion() + 1);
                });
    }

    public Map<String, Object> release(String id, Mutation input, Authentication auth) {
        return mutate(
                id,
                input,
                auth,
                "RELEASE",
                () -> {
                    var d = decision(id, auth);
                    if (((Number) d.get("version")).longValue() != input.expectedVersion())
                        throw new ConflictException("Decision changed.");
                    if (!"BLOCK_IP".equals(d.get("action")) || d.get("block_id") == null)
                        throw new ConflictException("A revoked session cannot be restored.");
                    jdbc.update(
                            "UPDATE siem_ip_blocks SET"
                                + " revoked_at=?,revoke_reason=?,revoked_by_user_id=?,version=version+1"
                                + " WHERE id=? AND source_type='AUTOMATIC' AND revoked_at IS NULL",
                            now(),
                            input.reason().substring(0, Math.min(500, input.reason().length())),
                            SiemDesktopV2Service.actor(auth),
                            d.get("block_id"));
                    jdbc.update(
                            "UPDATE soc_automation_decisions SET"
                                + " state='RELEASED',released_at=?,cooldown_until=?,released_by=?,release_reason=?,version=version+1"
                                + " WHERE id=?",
                            now(),
                            now().plusMinutes(10),
                            SiemDesktopV2Service.actor(auth),
                            input.reason(),
                            id);
                    prevention.publish();
                    changes.record("AUTOMATION", id, input.expectedVersion() + 1);
                });
    }

    public Map<String, Object> releaseSessionBlocks(
            String id, Mutation input, Authentication auth) {
        return mutate(
                id,
                input,
                auth,
                "RELEASE_DEMO_BLOCKS",
                () -> {
                    var demo = session(id, auth);
                    if (((Number) demo.get("version")).longValue() != input.expectedVersion())
                        throw new ConflictException("Demo changed.");
                    var decisions =
                            rows(
                                    "SELECT id,block_id FROM soc_automation_decisions WHERE"
                                        + " session_id=? AND block_id IS NOT NULL AND released_at"
                                        + " IS NULL AND expires_at>? ORDER BY id LIMIT 21",
                                    id,
                                    now());
                    if (decisions.size() > 20) throw new ConflictException("ACTIVE_BLOCK_LIMIT");
                    for (var d : decisions) {
                        jdbc.update(
                                "UPDATE siem_ip_blocks SET"
                                    + " revoked_at=?,revoked_by_user_id=?,revoke_reason=?,version=version+1"
                                    + " WHERE id=? AND source_type='AUTOMATIC' AND revoked_at IS"
                                    + " NULL",
                                now(),
                                SiemDesktopV2Service.actor(auth),
                                input.reason().substring(0, Math.min(500, input.reason().length())),
                                d.get("block_id"));
                        jdbc.update(
                                "UPDATE soc_automation_decisions SET"
                                    + " state='RELEASED',released_at=?,cooldown_until=?,released_by=?,release_reason=?,version=version+1"
                                    + " WHERE id=?",
                                now(),
                                now().plusMinutes(10),
                                SiemDesktopV2Service.actor(auth),
                                input.reason(),
                                d.get("id"));
                        changes.record("AUTOMATION", d.get("id").toString(), 0);
                    }
                    if (!decisions.isEmpty()) prevention.publish();
                    jdbc.update(
                            "UPDATE soc_automation_sessions SET version=version+1 WHERE id=?", id);
                    changes.record("AUTOMATION", id, input.expectedVersion() + 1);
                });
    }

    public Map<String, Object> resetCooldown(String id, Mutation input, Authentication auth) {
        return mutate(
                id,
                input,
                auth,
                "RESET_COOLDOWN",
                () -> {
                    var d = decision(id, auth);
                    if (((Number) d.get("version")).longValue() != input.expectedVersion()
                            || !"RELEASED".equals(d.get("state")))
                        throw new ConflictException("Released decision changed.");
                    jdbc.update(
                            "UPDATE soc_automation_decisions SET"
                                + " cooldown_until=?,released_by=?,release_reason=?,version=version+1"
                                + " WHERE id=?",
                            now(),
                            SiemDesktopV2Service.actor(auth),
                            input.reason(),
                            id);
                    changes.record("AUTOMATION", id, input.expectedVersion() + 1);
                });
    }

    private Map<String, Object> mutate(
            String id, Mutation input, Authentication auth, String op, Runnable action) {
        String actor = SiemDesktopV2Service.actor(auth);
        SiemDesktopV2Service.reason(input.reason());
        String payload = op + ":" + id + ":" + encode(input);
        return transactions.execute(
                s -> {
                    lock();
                    var prior = replay(actor, input.requestId(), payload, auth);
                    if (prior != null) return prior;
                    action.run();
                    remember(actor, input.requestId(), payload, id);
                    return id.startsWith("auto-demo-") ? session(id, auth) : decision(id, auth);
                });
    }

    /**
     * Called within the original incident ingestion transaction. No response or network IO here.
     */
    public void candidate(SiemElasticGateway.ElasticAlert alert, String incident) {
        if (!enabled
                || alert.ruleId() == null
                || alert.id() == null
                || !alert.id().matches("[A-Za-z0-9_-]{1,255}")
                || alert.timestamp() == null
                || (!SocAutomationEvidence.IP_RULES.contains(alert.ruleId())
                        && !SocDecoyLineage.RULE.equals(alert.ruleId()))
                || alert.sourceIps().size() != 1
                || !"flare-web".equals(alert.serviceId())) return;
        var active =
                rows(
                        "SELECT id,created_at,expires_at,targets_json FROM soc_automation_sessions"
                                + " WHERE state='ACTIVE' AND expires_at>? LIMIT 1",
                        now());
        if (active.isEmpty()) return;
        try {
            String ip = SiemPreventionService.canonicalPublicIp(alert.sourceIps().getFirst());
            if (!contains(parse(active.getFirst().get("targets_json")), ip)
                    || protectedIps.contains(ip)) return;
        } catch (BadRequestException invalid) {
            return;
        }
        if (jdbc.queryForObject(
                        "SELECT COUNT(*) FROM soc_automation_candidates WHERE state='PENDING'",
                        Integer.class)
                >= 1000) return;
        try {
            var at =
                    OffsetDateTime.parse(alert.timestamp())
                            .atZoneSameInstant(ZoneOffset.UTC)
                            .toLocalDateTime();
            if (at.isBefore(SocValidationService.at(active.getFirst(), "created_at"))
                    || at.isAfter(now().plusSeconds(30))) return;
            jdbc.update(
                    "INSERT IGNORE INTO"
                        + " soc_automation_candidates(alert_id,session_id,incident_id,rule_id,source_ip,alerted_at,context_json,created_at)"
                        + " VALUES (?,?,?,?,?,?,?,?)",
                    alert.id(),
                    active.getFirst().get("id"),
                    incident,
                    alert.ruleId(),
                    alert.sourceIps().getFirst(),
                    at,
                    encode(alert.detectionContext()),
                    now());
        } catch (java.time.format.DateTimeParseException ignored) {
        }
    }

    @Scheduled(
            fixedDelayString = "${soc.automation.poll-ms:5000}",
            initialDelayString = "${soc.automation.initial-delay-ms:10000}")
    public void tick() {
        if (!enabled || !busy.compareAndSet(false, true)) return;
        try {
            transactions.executeWithoutResult(
                    s -> {
                        lock();
                        reconcile();
                    });
            if (!resources.current().canStart()) return;
            var pending =
                    jdbc.query(
                            "SELECT alert_id FROM soc_automation_candidates WHERE state='PENDING'"
                                    + " ORDER BY created_at,alert_id LIMIT 25",
                            (r, n) -> r.getString(1));
            for (String id : pending)
                try {
                    var prepared = prepare(id);
                    transactions.executeWithoutResult(
                            s -> {
                                lock();
                                process(id, prepared);
                            });
                } catch (ConflictException rejected) {
                    transactions.executeWithoutResult(
                            s -> {
                                String reason = safeReason(rejected);
                                jdbc.update(
                                        "UPDATE soc_automation_candidates SET"
                                                + " state='SKIPPED',reason=? WHERE alert_id=? AND"
                                                + " state='PENDING'",
                                        reason,
                                        id);
                                if ("ALERT_REVISION_MISMATCH".equals(reason)) {
                                    var demo =
                                            rows(
                                                    "SELECT s.id,s.version FROM"
                                                        + " soc_automation_sessions s JOIN"
                                                        + " soc_automation_candidates c ON"
                                                        + " c.session_id=s.id WHERE c.alert_id=?"
                                                        + " AND s.state='ACTIVE' FOR UPDATE",
                                                    id);
                                    if (demo.size() == 1) pause(demo.getFirst(), "RULE_CHANGED");
                                }
                            });
                } catch (RuntimeException unavailable) {
                    transactions.executeWithoutResult(
                            s ->
                                    jdbc.update(
                                            "UPDATE soc_automation_candidates SET reason=? WHERE"
                                                    + " alert_id=? AND state='PENDING'",
                                            "RETRY_" + unavailable.getClass().getSimpleName(),
                                            id));
                    org.slf4j.LoggerFactory.getLogger(getClass())
                            .warn(
                                    "Automation verification deferred type={}",
                                    unavailable.getClass().getSimpleName());
                    break;
                }
        } finally {
            busy.set(false);
        }
    }

    private String safeReason(Exception e) {
        String value = e.getMessage();
        return value != null && value.matches("[A-Z_]{1,100}") ? value : "VERIFICATION_UNAVAILABLE";
    }

    private record Prepared(
            SocAutomationEvidence.Proof proof, JsonNode live, LocalDateTime from, long version) {}

    /** Slow remote verification must not hold the policy lock used by manual recovery. */
    private Prepared prepare(String id) {
        var c =
                rows(
                        "SELECT * FROM soc_automation_candidates WHERE alert_id=? AND"
                                + " state='PENDING'",
                        id);
        if (c.isEmpty()) throw new ConflictException("CANDIDATE_FINISHED");
        var candidate = c.getFirst();
        var active =
                rows(
                        "SELECT * FROM soc_automation_sessions WHERE id=? AND state='ACTIVE' AND"
                                + " expires_at>?",
                        candidate.get("session_id"),
                        now());
        if (active.isEmpty()) throw new ConflictException("DEMO_NOT_ACTIVE");
        var demo = active.getFirst();
        String rule = candidate.get("rule_id").toString(),
                ip = SiemPreventionService.canonicalPublicIp(candidate.get("source_ip").toString());
        if (protectedIps.contains(ip) || !contains(parse(demo.get("targets_json")), ip))
            throw new ConflictException("TARGET_NOT_ARMED");
        var alerted = SocValidationService.at(candidate, "alerted_at");
        if (alerted.isBefore(now().minusSeconds(180)) || alerted.isAfter(now().plusSeconds(30)))
            throw new ConflictException("STALE_ALERT");
        var frozen = parse(demo.get("revisions_json")).path(rule);
        var context = parse(candidate.get("context_json"));
        if (!context.path("revision").asText().equals(frozen.path("revision").asText()))
            throw new ConflictException("ALERT_REVISION_MISMATCH");
        LocalDateTime from = windowStart(demo, ip);
        var live = publisher.read(rule);
        return new Prepared(
                evidence.verify(rule, ip, frozen, context, from, alerted),
                live,
                from,
                ((Number) demo.get("version")).longValue());
    }

    private LocalDateTime windowStart(Map<String, Object> demo, String ip) {
        LocalDateTime from = SocValidationService.at(demo, "created_at");
        var previous =
                rows(
                        "SELECT expires_at,released_at FROM soc_automation_decisions WHERE"
                                + " target_type='IP' AND target=? AND block_id IS NOT NULL ORDER BY"
                                + " created_at DESC LIMIT 1",
                        ip);
        if (!previous.isEmpty()) {
            var last = previous.getFirst();
            var end =
                    SocValidationService.at(
                            last, last.get("released_at") != null ? "released_at" : "expires_at");
            if (end.isAfter(from)) from = end;
        }
        return from;
    }

    private void process(String id, Prepared prepared) {
        var candidates =
                rows(
                        "SELECT * FROM soc_automation_candidates WHERE alert_id=? AND"
                                + " state='PENDING' FOR UPDATE",
                        id);
        if (candidates.isEmpty()) return;
        var c = candidates.getFirst();
        var ss =
                rows(
                        "SELECT * FROM soc_automation_sessions WHERE id=? AND state='ACTIVE' AND"
                                + " expires_at>? FOR UPDATE",
                        c.get("session_id"),
                        now());
        if (ss.isEmpty()) throw new ConflictException("DEMO_NOT_ACTIVE");
        var demo = ss.getFirst();
        var original =
                rows(
                        "SELECT status,conclusion FROM siem_incidents WHERE id=? FOR UPDATE",
                        c.get("incident_id"));
        if (original.size() != 1
                || "CLOSED".equals(original.getFirst().get("status"))
                || "FALSE_POSITIVE".equals(original.getFirst().get("conclusion")))
            throw new ConflictException("INCIDENT_ALREADY_RESOLVED");
        String rule = c.get("rule_id").toString(),
                ip = SiemPreventionService.canonicalPublicIp(c.get("source_ip").toString());
        boolean decoy = SocDecoyLineage.RULE.equals(rule);
        if (protectedIps.contains(ip) || !contains(parse(demo.get("targets_json")), ip))
            throw new ConflictException("TARGET_NOT_ARMED");
        if (decoy && !"AUTO_SESSION_REVOKE".equals(demo.get("scenario"))
                || !decoy && !"IP_BLOCK".equals(demo.get("scenario")))
            throw new ConflictException("SCENARIO_MISMATCH");
        var at = SocValidationService.at(c, "alerted_at");
        if (at.isBefore(now().minusSeconds(180)) || at.isAfter(now().plusSeconds(30)))
            throw new ConflictException("STALE_ALERT");
        var frozen = parse(demo.get("revisions_json"));
        for (var catalog : rules.list())
            if (!Objects.equals(
                    catalog.activeRevision(),
                    frozen.path(catalog.ruleId()).path("catalogRevision").asText())) {
                pause(demo, "RULE_CHANGED");
                return;
            }
        var expected = frozen.path(rule);
        var context = parse(c.get("context_json"));
        if (!context.path("revision").asText().equals(expected.path("revision").asText()))
            throw new ConflictException("ALERT_REVISION_MISMATCH");
        var live = prepared.live();
        if (live.path("revision").asLong(-1) != expected.path("revision").asLong(-2)
                || !canonical(live, expected.path("definition"))) {
            pause(demo, "RULE_CHANGED");
            return;
        }
        if (!resources.current().canStart()) throw new ConflictException("RESOURCE_UNAVAILABLE");
        if (jdbc.queryForObject(
                        "SELECT COUNT(*) FROM soc_automation_decisions WHERE created_at>?",
                        Integer.class,
                        now().minusMinutes(1))
                >= 10) throw new ConflictException("DECISION_RATE_LIMIT");
        if (jdbc.queryForObject(
                        "SELECT COUNT(*) FROM soc_automation_decisions WHERE target=? AND rule_id=?"
                                + " AND cooldown_until>?",
                        Integer.class,
                        ip,
                        rule,
                        now())
                > 0) throw new ConflictException("FALSE_POSITIVE_COOLDOWN");
        LocalDateTime from = windowStart(demo, ip);
        if (!from.equals(prepared.from())
                || ((Number) demo.get("version")).longValue() != prepared.version())
            throw new ConflictException("EVIDENCE_SUPERSEDED");
        if (!decoy
                && jdbc.queryForObject(
                                "SELECT COUNT(*) FROM siem_ip_blocks WHERE ip_address=? AND"
                                        + " revoked_at IS NULL AND (expires_at IS NULL OR"
                                        + " expires_at>?)",
                                Integer.class,
                                ip,
                                now())
                        > 0) throw new ConflictException("IP_ALREADY_BLOCKED");
        var proof = prepared.proof();
        String target = decoy ? proof.session() : ip;
        if (decoy && (target == null || proof.user() == null))
            throw new ConflictException("NO_SOURCE_SESSION");
        if (jdbc.queryForObject(
                        "SELECT COUNT(*) FROM soc_automation_decisions WHERE session_id=? AND"
                                + " target=? AND rule_id=? AND state='WOULD_APPLY'",
                        Integer.class,
                        demo.get("id"),
                        target,
                        rule)
                > 0) throw new ConflictException("ALREADY_OBSERVED");
        String evidenceKey =
                hash(
                        encode(
                                List.of(
                                        demo.get("id"),
                                        rule,
                                        expected,
                                        target,
                                        proof.sources().stream()
                                                .map(x -> x.index() + ":" + x.id())
                                                .sorted()
                                                .toList())));
        if (jdbc.queryForObject(
                        "SELECT COUNT(*) FROM soc_automation_decisions WHERE evidence_key=?",
                        Integer.class,
                        evidenceKey)
                > 0) throw new ConflictException("DUPLICATE_EVIDENCE");
        if (!decoy
                && jdbc.queryForObject(
                                "SELECT COUNT(*) FROM siem_ip_blocks WHERE source_type='AUTOMATIC'"
                                        + " AND revoked_at IS NULL AND expires_at>?",
                                Integer.class,
                                now())
                        >= 20) throw new ConflictException("ACTIVE_BLOCK_LIMIT");
        String decision = "auto-decision-" + UUID.randomUUID();
        boolean enforce = "ENFORCE".equals(demo.get("mode"));
        String block = null;
        Long policy = null;
        LocalDateTime expiry = null;
        if (enforce) {
            if (decoy) {
                var roles =
                        jdbc.query(
                                "SELECT role FROM tbl_nguoi_dung WHERE id=? AND is_deleted=FALSE"
                                        + " FOR UPDATE",
                                (r, n) -> r.getString(1),
                                proof.user());
                if (roles.size() != 1
                        || !"ROLE_CUSTOMER"
                                .equals(
                                        com.flarefitness.backend.security.CurrentUserPrincipal
                                                .toAuthority(roles.getFirst())))
                    throw new ConflictException("CUSTOMER_SESSION_REQUIRED");
                sessions.revokeOne(target, proof.user(), "SYSTEM automation " + decision);
            } else {
                int prior =
                        jdbc.queryForObject(
                                "SELECT COUNT(*) FROM soc_automation_decisions WHERE session_id=?"
                                    + " AND target_type='IP' AND target=? AND block_id IS NOT NULL"
                                    + " AND cooldown_until IS NULL",
                                Integer.class,
                                demo.get("id"),
                                ip);
                expiry = now().plusMinutes(prior == 0 ? 2 : prior == 1 ? 5 : 10);
                block = "ip-block-" + UUID.randomUUID();
                jdbc.update(
                        "INSERT INTO"
                            + " siem_ip_blocks(id,ip_address,reason,source_type,incident_id,started_at,expires_at,version,duration_type)"
                            + " VALUES (?,?,?,'AUTOMATIC',?,?,?,0,'TEMPORARY')",
                        block,
                        ip,
                        "SYSTEM demo " + rule,
                        c.get("incident_id"),
                        now(),
                        expiry);
                prevention.publish();
                policy =
                        jdbc.queryForObject(
                                "SELECT published_policy_version FROM siem_ip_blocks WHERE id=?",
                                Long.class,
                                block);
            }
        }
        jdbc.update(
                "INSERT INTO"
                    + " soc_automation_decisions(id,session_id,incident_id,rule_id,target_type,target,action,state,reason,evidence_key,block_id,policy_version,created_at,expires_at)"
                    + " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                decision,
                demo.get("id"),
                c.get("incident_id"),
                rule,
                decoy ? "SESSION" : "IP",
                target,
                proof.action(),
                !enforce ? "WOULD_APPLY" : decoy ? "APPLIED" : "PUBLISHED",
                "SYSTEM: verified "
                        + proof.sources().size()
                        + " distinct source requests; required "
                        + proof.required(),
                evidenceKey,
                block,
                policy,
                now(),
                expiry);
        int n = 0;
        for (var source : proof.sources())
            jdbc.update(
                    "INSERT INTO"
                        + " soc_automation_evidence(decision_id,ordinal,source_index,source_document_id,request_id,occurred_at,snapshot_json)"
                        + " VALUES (?,?,?,?,?,?,?)",
                    decision,
                    n++,
                    source.index(),
                    source.id(),
                    source.requestId(),
                    source.at(),
                    encode(source.snapshot()));
        jdbc.update(
                "UPDATE soc_automation_candidates SET state='DECIDED',reason=NULL WHERE alert_id=?",
                id);
        jdbc.update(
                "INSERT INTO siem_incident_history(id,incident_id,action,detail,ngay_tao) VALUES"
                        + " (?,?,?,?,?)",
                "siem-history-" + UUID.randomUUID(),
                c.get("incident_id"),
                "AUTOMATION_DECIDED",
                decision + " · SYSTEM · " + proof.action(),
                now());
        changes.record("AUTOMATION", decision, 0);
        changes.record("INCIDENT", c.get("incident_id").toString(), 0);
        if (block != null) changes.record("IP_BLOCK", block, 0);
        if (decoy && enforce)
            changes.record("SESSION_RESPONSE", c.get("incident_id").toString(), 0);
    }

    private void pause(Map<String, Object> demo, String reason) {
        jdbc.update(
                "UPDATE soc_automation_sessions SET state=?,version=version+1 WHERE id=?",
                reason,
                demo.get("id"));
        changes.record(
                "AUTOMATION",
                demo.get("id").toString(),
                ((Number) demo.get("version")).longValue() + 1);
    }

    @Scheduled(fixedDelay = 300000, initialDelay = 300000)
    public void retention() {
        if (!enabled) return;
        transactions.executeWithoutResult(
                s -> {
                    // Retire only old terminal evidence; never hold the IP policy/recovery lock.
                    jdbc.update("UPDATE soc_automation_lock SET id=id WHERE id=1");
                    var ids =
                            jdbc.query(
                                    "SELECT id FROM soc_automation_decisions WHERE created_at<? AND"
                                        + " state IN ('RELEASED','EXPIRED','WOULD_APPLY','APPLIED')"
                                        + " ORDER BY created_at LIMIT 100",
                                    (r, n) -> r.getString(1),
                                    now().minusDays(30));
                    for (String id : ids) {
                        jdbc.update("DELETE FROM soc_automation_evidence WHERE decision_id=?", id);
                        jdbc.update("DELETE FROM soc_automation_mutations WHERE result_id=?", id);
                        jdbc.update("DELETE FROM soc_automation_decisions WHERE id=?", id);
                    }
                    jdbc.update(
                            "DELETE FROM soc_automation_candidates WHERE created_at<? LIMIT 1000",
                            now().minusDays(30));
                });
    }

    private void reconcile() {
        jdbc.update(
                "UPDATE soc_automation_candidates c JOIN soc_automation_sessions s ON"
                    + " s.id=c.session_id SET c.state='SKIPPED',c.reason='DEMO_NOT_ACTIVE' WHERE"
                    + " c.state='PENDING' AND (s.state<>'ACTIVE' OR s.expires_at<=?)",
                now());
        jdbc.update(
                "UPDATE soc_automation_sessions SET state='EXPIRED',version=version+1 WHERE"
                        + " state='ACTIVE' AND expires_at<=?",
                now());
        // Manual release is authoritative too; stale alert windows cannot silently recreate it.
        jdbc.update(
                "UPDATE soc_automation_decisions d JOIN siem_ip_blocks b ON b.id=d.block_id SET"
                    + " d.state='RELEASED',d.released_at=b.revoked_at,d.cooldown_until=DATE_ADD(b.revoked_at,INTERVAL"
                    + " 10 MINUTE),d.version=d.version+1 WHERE b.revoked_at IS NOT NULL AND"
                    + " d.released_at IS NULL");
        jdbc.update(
                "UPDATE soc_automation_decisions SET state='EXPIRED',version=version+1 WHERE"
                    + " block_id IS NOT NULL AND released_at IS NULL AND expires_at<=? AND state IN"
                    + " ('PUBLISHED','ACKNOWLEDGED')",
                now());
        jdbc.update(
                "UPDATE soc_automation_decisions d SET state='ACKNOWLEDGED',version=version+1 WHERE"
                        + " state='PUBLISHED' AND expires_at>? AND EXISTS (SELECT 1 FROM"
                        + " siem_prevention_policies p WHERE p.version>=d.policy_version AND"
                        + " p.acknowledged_at IS NOT NULL)",
                now());
    }

    private static boolean contains(JsonNode values, String expected) {
        for (var v : values) if (expected.equals(v.asText())) return true;
        return false;
    }

    private List<Map<String, Object>> rows(String query, Object... args) {
        return SocUtcRows.query(jdbc, query, args);
    }
}
