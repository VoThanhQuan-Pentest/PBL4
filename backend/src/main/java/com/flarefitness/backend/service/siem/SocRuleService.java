package com.flarefitness.backend.service.siem;

import com.fasterxml.jackson.databind.*;
import com.fasterxml.jackson.databind.node.*;
import com.flarefitness.backend.exception.*;

import jakarta.validation.constraints.*;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;

@Service
public class SocRuleService {
    @org.springframework.beans.factory.annotation.Autowired private SocRuleJobStore jobStore;
    @org.springframework.beans.factory.annotation.Autowired private SocChangeFeed changes;
    private final JdbcTemplate jdbc;
    private final ObjectMapper json;
    private final SocRulePublisher publisher;
    private final Map<String, ObjectNode> templates = new LinkedHashMap<>();
    private final ObjectNode retiredTemplate;
    private static final String RETIRED_WEB="flare-lab-high-web-heuristic";
    private final ExecutorService executor =
            Executors.newSingleThreadExecutor(
                    r -> {
                        var t = new Thread(r, "soc-rule-worker");
                        t.setDaemon(true);
                        return t;
                    });
    private final AtomicBoolean busy = new AtomicBoolean();

    public SocRuleService(JdbcTemplate jdbc, ObjectMapper json, SocRulePublisher publisher) {
        this.jdbc = jdbc;
        this.json = json;
        this.publisher = publisher;
        try (var input = getClass().getResourceAsStream("/soc/demo-rules.ndjson")) {
            if (input == null) throw new IllegalStateException("Missing rule templates.");
            for (String line :
                    new String(input.readAllBytes(), StandardCharsets.UTF_8)
                            .lines()
                            .filter(s -> !s.isBlank())
                            .toList()) {
                var node = (ObjectNode) json.readTree(line);
                if (templates.put(node.path("rule_id").asText(), normalize(node)) != null)
                    throw new IllegalStateException("Duplicate owned rule template.");
            }
        } catch (IOException e) {
            throw new IllegalStateException("Cannot load owned rule templates.", e);
        }
        try(var input=getClass().getResourceAsStream("/soc/retired-web-rule.json")) {
            retiredTemplate=normalize(json.readTree(input));
            if(!RETIRED_WEB.equals(retiredTemplate.path("rule_id").asText())||retiredTemplate.path("enabled").asBoolean())throw new IllegalStateException("Invalid retirement template.");
        }catch(IOException e){throw new IllegalStateException("Retirement template unavailable.",e);}
        try (var manifest = getClass().getResourceAsStream("/soc/owned-rule-ids.json")) {
            if (manifest == null) throw new IllegalStateException("Missing owned rule manifest.");
            var ids = new LinkedHashSet<String>();
            for (var id : json.readTree(manifest))
                if (!ids.add(id.asText())) throw new IllegalStateException("Duplicate owned rule ID.");
            if (!templates.keySet().equals(ids))
                throw new IllegalStateException("Owned rule manifest does not match templates.");
        } catch (IOException invalid) {
            throw new IllegalStateException("Cannot read owned rule manifest.", invalid);
        }
    }

    public record Catalog(
            String ruleId,
            String name,
            long version,
            String state,
            String activeRevision,
            JsonNode activeDefinition,
            JsonNode template,
            boolean publisherEnabled) {}

    @Transactional(readOnly = true)
    public List<Catalog> list() {
        return templates.keySet().stream().map(this::catalog).toList();
    }

    public Catalog catalog(String id) {
        var template = template(id);
        var rows = jdbc.queryForList("SELECT * FROM siem_rule_catalog WHERE rule_id=?", id);
        if (rows.isEmpty())
            return new Catalog(
                    id,
                    template.path("name").asText(),
                    0,
                    "UNVERIFIED",
                    null,
                    null,
                    template.deepCopy(),
                    publisher.enabled());
        var row = rows.getFirst();
        String active = (String) row.get("active_revision");
        return new Catalog(
                id,
                template.path("name").asText(),
                ((Number) row.get("version")).longValue(),
                row.get("state").toString(),
                active,
                active == null ? null : revision(active).definition(),
                template.deepCopy(),
                publisher.enabled());
    }

    public Map<String,Object> retirement() {
        if(!publisher.enabled())return Map.of("exists",false,"publisher_enabled",false);
        try {publisher.read(RETIRED_WEB);return Map.of("exists",true,"publisher_enabled",true,"catalog",catalog(RETIRED_WEB));}
        catch(ServiceUnavailableException unavailable){if(unavailable.getMessage().contains("404"))return Map.of("exists",false,"publisher_enabled",true);throw unavailable;}
    }

    public record Mutation(
            @NotNull @Min(0) Long expectedVersion,
            @NotBlank @Pattern(regexp = "[A-Za-z0-9_-]{8,64}") String requestId,
            @NotBlank @Size(min = 10, max = 2000) String reason) {}

    public record Draft(
            @NotNull @Min(0) Long expectedVersion,
            @NotBlank @Pattern(regexp = "[A-Za-z0-9_-]{8,64}") String requestId,
            @NotBlank @Size(min = 10, max = 2000) String reason,
            @Min(1) @Max(10000) Integer threshold,
            @Min(1) @Max(60) Integer windowMinutes,
            @NotBlank @Pattern(regexp = "LOW|MEDIUM|HIGH|URGENT") String severity,
            boolean enabled,
            @Size(max = 50) List<@Size(max = 64) String> excludedIps,
            @Size(max = 50) List<@Size(max = 160) String> excludedPaths,
            @Min(1) @Max(1000) Integer cardinality) {
        public Draft(Long version,String request,String reason,Integer threshold,Integer window,String severity,boolean enabled,List<String> ips,List<String> paths) {
            this(version,request,reason,threshold,window,severity,enabled,ips,paths,null);
        }
    }

    public record Revision(
            String id,
            String ruleId,
            JsonNode definition,
            String checksum,
            String author,
            String reason,
            LocalDateTime createdAt) {}

    @Transactional(readOnly = true)
    public List<Revision> revisions(String id) {
        template(id);
        return jdbc
                .query(
                        "SELECT id FROM siem_rule_revisions WHERE rule_id=? ORDER BY created_at"
                            + " DESC,id LIMIT 100",
                        (r, n) -> r.getString(1),
                        id)
                .stream()
                .map(this::revision)
                .toList();
    }

    public Revision revision(String id) {
        var rows = jdbc.queryForList("SELECT * FROM siem_rule_revisions WHERE id=?", id);
        if (rows.isEmpty()) throw new ResourceNotFoundException("Rule revision not found.");
        var r = rows.getFirst();
        return new Revision(
                id,
                r.get("rule_id").toString(),
                parse(r.get("definition_json").toString()),
                r.get("definition_hash").toString(),
                r.get("author_id").toString(),
                r.get("reason").toString(),
                time("siem_rule_revisions", id, "created_at"));
    }

    @Transactional
    public Revision draft(String id, Draft input, Authentication auth) {
        String actor = SiemDesktopV2Service.actor(auth);
        SiemDesktopV2Service.reason(input.reason());
        if(RETIRED_WEB.equals(id)&&input.enabled())throw new BadRequestException("Retired rules can only be disabled.");
        lock();
        var base = catalog(id).activeDefinition();
        var definition = base == null ? template(id).deepCopy() : normalize(base);
        if (!definition.path("query").equals(template(id).path("query"))
                || !definition.path("index").equals(template(id).path("index"))
                || !definition.path("type").equals(template(id).path("type"))
                || !definition.path("interval").asText().equals("1m")
                || !definition.path("language").equals(template(id).path("language"))
                || !definition.path("to").asText().equals("now")
                || !definition
                        .path("threshold")
                        .path("field")
                        .equals(template(id).path("threshold").path("field"))
                || !cardinalityShape(definition,template(id)))
            throw new ConflictException(
                    "External rule logic requires explicit review before using this template"
                        + " editor.");
        for (var filter : definition.path("filters")) {
            var excluded = filter.path("bool").path("must_not");
            if (filter.size() != 1
                    || filter.path("bool").size() != 1
                    || !excluded.isArray()
                    || excluded.size() != 1
                    || excluded.get(0).size() != 1
                    || !excluded.get(0).path("term").isObject()
                    || excluded.get(0).path("term").size() != 1
                    || !(excluded.get(0).path("term").has("source.ip")
                            || excluded.get(0).path("term").has("url.path")))
                throw new ConflictException("External filter logic requires explicit review.");
        }
        definition.set("filters", json.createArrayNode());
        if (input.windowMinutes() != null)
            definition.put("from", "now-" + input.windowMinutes() + "m");
        if (input.threshold() != null) {
            if (!"threshold".equals(definition.path("type").asText()))
                throw new BadRequestException("This rule does not have a threshold.");
            ((ObjectNode) definition.path("threshold")).put("value", input.threshold());
        }
        if(input.cardinality()!=null) {
            var values=definition.path("threshold").path("cardinality");
            if(!values.isArray() || values.size()!=1)throw new BadRequestException("This template does not have cardinality.");
            ((ObjectNode)values.get(0)).put("value",input.cardinality());
        }
        definition.put(
                "severity",
                input.severity().equals("URGENT")
                        ? "critical"
                        : input.severity().toLowerCase(Locale.ROOT));
        definition.put(
                "risk_score",
                switch (input.severity()) {
                    case "LOW" -> 21;
                    case "MEDIUM" -> 47;
                    case "HIGH" -> 73;
                    default -> 99;
                });
        definition.put("enabled", input.enabled());
        var filters = (ArrayNode) definition.withArray("filters");
        for (String ip : input.excludedIps() == null ? List.<String>of() : input.excludedIps()) {
            if (!ip.matches("[0-9A-Fa-f:.]+(?:/[0-9]{1,3})?") || ip.length() > 64)
                throw new BadRequestException("Exceptions require numeric IP/CIDR values.");
            try {
                String[] pieces = ip.split("/", -1);
                if (!pieces[0].contains(":")
                        && !pieces[0].matches("(?:[0-9]{1,3}\\.){3}[0-9]{1,3}"))
                    throw new IllegalArgumentException();
                var addr = java.net.InetAddress.getByName(pieces[0]);
                int max = addr.getAddress().length * 8;
                if (pieces.length > 1
                        && (Integer.parseInt(pieces[1]) < 0 || Integer.parseInt(pieces[1]) > max))
                    throw new IllegalArgumentException();
            } catch (Exception e) {
                throw new BadRequestException("Invalid IP/CIDR exception.");
            }
            filters.addObject()
                    .set(
                            "bool",
                            json.valueToTree(
                                    Map.of(
                                            "must_not",
                                            List.of(Map.of("term", Map.of("source.ip", ip))))));
        }
        for (String path :
                input.excludedPaths() == null ? List.<String>of() : input.excludedPaths()) {
            if (!path.matches("/[A-Za-z0-9._/\\-]{0,159}"))
                throw new BadRequestException("Path exceptions use literal paths only.");
            filters.addObject()
                    .set(
                            "bool",
                            json.valueToTree(
                                    Map.of(
                                            "must_not",
                                            List.of(Map.of("term", Map.of("url.path", path))))));
        }
        var prior = byRequest(input.requestId());
        if (prior != null) {
            if (!prior.ruleId().equals(id)
                    || !prior.author().equals(actor)
                    || !prior.reason().equals(input.reason().trim())
                    || !prior.checksum().equals(hash(definition)))
                throw new ConflictException("Request ID reused.");
            return prior;
        }
        ensureCatalog(id);
        checkVersion(id, input.expectedVersion());
        var revision = save(id, definition, actor, input.reason(), input.requestId());
        jdbc.update(
                "UPDATE siem_rule_catalog SET version=version+1,updated_at=? WHERE rule_id=?",
                LocalDateTime.now(ZoneOffset.UTC),
                id);
        changes.record("RULE_CATALOG",id,0);
        return revision;
    }

    @Transactional
    public Catalog refresh(String id, Mutation input, Authentication auth) {
        String actor = SiemDesktopV2Service.actor(auth);
        SiemDesktopV2Service.reason(input.reason());
        template(id);
        var replay = byRequest(input.requestId());
        if (replay != null) {
            if (!replay.ruleId().equals(id)
                    || !replay.author().equals(actor)
                    || !replay.reason().equals(input.reason().trim()))
                throw new ConflictException("Request ID reused.");
            return catalog(id);
        }
        var actual = normalize(publisher.read(id));
        if (!id.equals(actual.path("rule_id").asText()))
            throw new ConflictException("Publisher returned another rule.");
        lock();
        ensureCatalog(id);
        var previous = byRequest(input.requestId());
        if (previous != null) {
            if (!previous.ruleId().equals(id)
                    || !previous.author().equals(actor)
                    || !previous.reason().equals(input.reason().trim()))
                throw new ConflictException("Request ID reused.");
            return catalog(id);
        }
        checkVersion(id, input.expectedVersion());
        var r = save(id, actual, actor, input.reason(), input.requestId());
        jdbc.update(
                "UPDATE siem_rule_catalog SET"
                    + " active_revision=?,active_hash=?,state='APPLIED',version=version+1,updated_at=?"
                    + " WHERE rule_id=?",
                r.id(),
                r.checksum(),
                LocalDateTime.now(ZoneOffset.UTC),
                id);
        changes.record("RULE_CATALOG",id,0);
        return catalog(id);
    }

    static boolean cardinalityShape(JsonNode actual,JsonNode template) {
        var a=actual.path("threshold").path("cardinality");var b=template.path("threshold").path("cardinality");
        if(a.isEmpty() && b.isEmpty())return true;
        return a.isArray()&&b.isArray()&&a.size()==1&&b.size()==1&&a.get(0).path("field").equals(b.get(0).path("field"))
            && a.get(0).path("value").canConvertToInt()&&a.get(0).path("value").asInt()>0&&a.get(0).path("value").asInt()<=1000;
    }
    @Transactional
    public Revision adopt(String id,Mutation input,Authentication auth) {
        String actor=SiemDesktopV2Service.actor(auth);SiemDesktopV2Service.reason(input.reason());lock();
        var current=catalog(id);
        var definition=template(id).deepCopy();var prior=byRequest(input.requestId());
        if(prior!=null){if(!prior.ruleId().equals(id)||!prior.author().equals(actor)||!prior.checksum().equals(hash(definition))||!prior.reason().equals(input.reason().trim()))throw new ConflictException("Request ID reused.");return prior;}
        if(current.version()!=input.expectedVersion())throw new ConflictException("Rule changed; refresh first.");
        ensureCatalog(id);var saved=save(id,definition,actor,input.reason(),input.requestId());
        jdbc.update("UPDATE siem_rule_catalog SET version=version+1,updated_at=? WHERE rule_id=?",LocalDateTime.now(ZoneOffset.UTC),id);
        changes.record("RULE_CATALOG",id,0);return saved;
    }

    public record Preview(
            @NotNull @Min(0) Long expectedVersion,
            @NotBlank @Pattern(regexp = "[A-Za-z0-9_-]{8,64}") String requestId,
            @NotBlank @Size(min = 10, max = 2000) String reason,
            @NotNull @Min(1) @Max(1440) Integer rangeMinutes,
            @NotNull LocalDateTime timeframeEnd) {}

    public record Job(
            String id,
            String requestId,
            String ruleId,
            String revisionId,
            String action,
            String state,
            String errorCode,
            JsonNode result,
            LocalDateTime createdAt) {}

    @Transactional
    public Job preview(String revisionId, Preview input, Authentication auth) {
        if (input.timeframeEnd().isAfter(LocalDateTime.now(ZoneOffset.UTC).plusMinutes(1))
                || input.timeframeEnd().isBefore(LocalDateTime.now(ZoneOffset.UTC).minusDays(7)))
            throw new BadRequestException("Preview end must be within the last seven days.");
        return queue(
                revisionId,
                "PREVIEW",
                input.expectedVersion(),
                input.requestId(),
                input.reason(),
                input.rangeMinutes(),
                input.timeframeEnd(),
                auth);
    }

    @Transactional
    public Job publish(String revisionId, Mutation input, Authentication auth) {
        return queue(
                revisionId,
                "PUBLISH",
                input.expectedVersion(),
                input.requestId(),
                input.reason(),
                null,
                null,
                auth);
    }

    private Job queue(
            String revisionId,
            String action,
            long expected,
            String requestId,
            String reason,
            Integer minutes,
            LocalDateTime end,
            Authentication auth) {
        if (end != null) end = end.truncatedTo(java.time.temporal.ChronoUnit.MICROS);
        String actor = SiemDesktopV2Service.actor(auth);
        reason = SiemDesktopV2Service.reason(reason);
        if (!publisher.enabled())
            throw new ServiceUnavailableException("Rule publisher is disabled.");
        lock();
        var revision = revision(revisionId);
        template(revision.ruleId());
        if(RETIRED_WEB.equals(revision.ruleId())&&revision.definition().path("enabled").asBoolean())throw new BadRequestException("Retired rules can only be disabled.");
        var previous =
                jdbc.queryForList(
                        "SELECT id,actor_id,action,revision_id,reason,range_minutes,timeframe_end"
                            + " FROM siem_rule_jobs WHERE request_id=?",
                        requestId);
        if (!previous.isEmpty()) {
            var p = previous.getFirst();
            if (!actor.equals(p.get("actor_id"))
                    || !action.equals(p.get("action"))
                    || !revisionId.equals(p.get("revision_id"))
                    || !reason.trim().equals(p.get("reason"))
                    || !Objects.equals(minutes, p.get("range_minutes"))
                    || !Objects.equals(
                            end == null
                                    ? null
                                    : end.truncatedTo(java.time.temporal.ChronoUnit.MICROS),
                            jdbc.queryForObject(
                                    "SELECT timeframe_end FROM siem_rule_jobs WHERE id=?",
                                    (r, n) -> r.getObject(1, LocalDateTime.class),
                                    p.get("id"))))
                throw new ConflictException("Request ID reused.");
            return job(p.get("id").toString());
        }
        checkVersion(revision.ruleId(), expected);
        if (jdbc.queryForObject(
                        "SELECT COUNT(*) FROM siem_rule_jobs WHERE state IN"
                            + " ('PENDING','RUNNING','UNKNOWN')",
                        Long.class)
                >= 5) throw new TooManyRequestsException("Rule job queue is full.");
        var catalog = catalog(revision.ruleId());
        if (action.equals("PUBLISH")) {
            if (catalog.activeRevision() == null)
                throw new ConflictException("Refresh the active ELK rule before publishing.");
            if (jdbc.queryForObject(
                            "SELECT COUNT(*) FROM siem_rule_jobs WHERE revision_id=? AND"
                                + " action='PREVIEW' AND state='SUCCEEDED' AND completed_at>?",
                            Long.class,
                            revisionId,
                            LocalDateTime.now(ZoneOffset.UTC).minusHours(1))
                    == 0) throw new ConflictException("A successful recent preview is required.");
        }
        String id = "rule-job-" + UUID.randomUUID();
        jdbc.update(
                "INSERT INTO"
                    + " siem_rule_jobs(id,request_id,revision_id,rule_id,actor_id,action,state,reason,base_hash,timeframe_end,range_minutes,created_at)"
                    + " VALUES (?,?,?,?,?,?,'PENDING',?,?,?,?,?)",
                id,
                requestId,
                revisionId,
                revision.ruleId(),
                actor,
                action,
                reason.trim(),
                catalog.activeDefinition() == null ? null : hash(catalog.activeDefinition()),
                end,
                minutes,
                LocalDateTime.now(ZoneOffset.UTC));
        changes.record("RULE_JOB",id,0);
        return job(id);
    }

    @Transactional(readOnly = true)
    public List<Job> jobs(String id) {
        template(id);
        return jdbc
                .query(
                        "SELECT id FROM siem_rule_jobs WHERE rule_id=? ORDER BY created_at DESC,id"
                            + " LIMIT 100",
                        (r, n) -> r.getString(1),
                        id)
                .stream()
                .map(this::job)
                .toList();
    }

    public Job job(String id) {
        var rows = jdbc.queryForList("SELECT * FROM siem_rule_jobs WHERE id=?", id);
        if (rows.isEmpty()) throw new ResourceNotFoundException("Rule job not found.");
        var r = rows.getFirst();
        return new Job(
                id,
                r.get("request_id").toString(),
                r.get("rule_id").toString(),
                r.get("revision_id").toString(),
                r.get("action").toString(),
                r.get("state").toString(),
                (String) r.get("error_code"),
                r.get("result_json") == null ? null : parse(r.get("result_json").toString()),
                time("siem_rule_jobs", id, "created_at"));
    }

    @Scheduled(fixedDelay = 2000)
    public void dispatch() {
        if (!publisher.enabled() || !busy.compareAndSet(false, true)) return;
        try {
            executor.submit(
                    () -> {
                        try {
                            runNext();
                        } finally {
                            busy.set(false);
                        }
                    });
        } catch (RuntimeException e) {
            busy.set(false);
        }
    }

    void runNext() {
        jobStore.recoverStale();
        var ids =
                jdbc.query(
                        "SELECT id FROM siem_rule_jobs WHERE state='PENDING' OR (state='UNKNOWN'"
                            + " AND attempts<3 AND completed_at<UTC_TIMESTAMP()-INTERVAL 30 SECOND)"
                            + " ORDER BY created_at,id LIMIT 1",
                        (r, n) -> r.getString(1));
        if (ids.isEmpty()) return;
        String id = ids.getFirst();
        if (!jobStore.begin(id)) return;
        var row = jdbc.queryForList("SELECT * FROM siem_rule_jobs WHERE id=?", id).getFirst();
        var revision = revision(row.get("revision_id").toString());
        try {
            ObjectNode result = json.createObjectNode();
            if ("PREVIEW".equals(row.get("action"))) {
                var end =
                        jdbc.queryForObject(
                                "SELECT timeframe_end FROM siem_rule_jobs WHERE id=?",
                                (r, n) -> r.getObject(1, LocalDateTime.class),
                                id);
                int remaining = ((Number) row.get("range_minutes")).intValue(),
                        chunks = 0,
                        warnings = 0,
                        errors = 0;
                boolean complete = true;
                long deadline =
                        System.nanoTime() + java.util.concurrent.TimeUnit.SECONDS.toNanos(60);
                while (remaining > 0) {
                    if (System.nanoTime() > deadline)
                        throw new ConflictException("PREVIEW_TIME_BUDGET");
                    int minutes = Math.min(60, remaining);
                    var response =
                            publisher.preview(
                                    revision.definition(),
                                    minutes,
                                    end,
                                    Duration.ofNanos(Math.max(1, deadline - System.nanoTime())));
                    if (System.nanoTime() > deadline)
                        throw new ConflictException("PREVIEW_TIME_BUDGET");
                    complete &=
                            response.path("isAborted").isBoolean()
                                    && !response.path("isAborted").asBoolean()
                                    && response.path("logs").isArray()
                                    && !response.path("logs").isEmpty();
                    for (var log : response.path("logs")) {
                        if (!log.path("warnings").isArray() || !log.path("errors").isArray())
                            throw new ConflictException("PREVIEW_SCHEMA_MISMATCH");
                        warnings += log.path("warnings").size();
                        errors += log.path("errors").size();
                    }
                    if (!complete || warnings > 0 || errors > 0)
                        throw new ConflictException("PREVIEW_INCOMPLETE");
                    remaining -= minutes;
                    end = end.minusMinutes(minutes);
                    chunks++;
                }
                result.put("complete", true);
                result.put("warnings", warnings);
                result.put("errors", errors);
                result.put("chunks", chunks);
                result.put("range_minutes", ((Number) row.get("range_minutes")).intValue());
            } else {
                var actual = normalize(publisher.read(revision.ruleId()));
                String actualHash = hash(actual), base = (String) row.get("base_hash");
                // A retry after a lost reply succeeds only if the desired definition is already
                // running.
                if (!actualHash.equals(revision.checksum())) {
                    if (!actualHash.equals(base)) throw new ConflictException("RULE_DRIFT");
                    publisher.update(revision.definition());
                    actual = normalize(publisher.read(revision.ruleId()));
                    if (!hash(actual).equals(revision.checksum()))
                        throw new ConflictException("READBACK_MISMATCH");
                }
                jobStore.applied(id,revision.ruleId(),revision.id(),revision.checksum());
                result.put("verified", true);
            }
            jobStore.succeeded(id,encode(result));
        } catch (Exception e) {
            String code = e instanceof ConflictException ? e.getMessage() : "PUBLISHER_UNAVAILABLE";
            String state =
                    "PUBLISH".equals(row.get("action")) && !(e instanceof ConflictException)
                            ? "UNKNOWN"
                            : "FAILED";
            jobStore.failed(id,state,code);
        }
    }

    @Transactional
    public Revision restore(String revisionId, Mutation input, Authentication auth) {
        String actor = SiemDesktopV2Service.actor(auth);
        SiemDesktopV2Service.reason(input.reason());
        lock();
        var old = revision(revisionId);
        var prior = byRequest(input.requestId());
        if (prior != null) {
            if (!prior.ruleId().equals(old.ruleId())
                    || !prior.author().equals(actor)
                    || !prior.reason().equals(input.reason().trim())
                    || !prior.checksum().equals(old.checksum()))
                throw new ConflictException("Request ID reused.");
            return prior;
        }
        checkVersion(old.ruleId(), input.expectedVersion());
        var restored =
                save(old.ruleId(), old.definition(), actor, input.reason(), input.requestId());
        jdbc.update(
                "UPDATE siem_rule_catalog SET version=version+1,updated_at=? WHERE rule_id=?",
                LocalDateTime.now(ZoneOffset.UTC),
                old.ruleId());
        changes.record("RULE_CATALOG",old.ruleId(),0);
        return restored;
    }

    @Transactional
    public Job reconcile(String id, Mutation input, Authentication auth) {
        String actor = SiemDesktopV2Service.actor(auth);
        SiemDesktopV2Service.reason(input.reason());
        lock();
        var j = job(id);
        var existing =
                jdbc.queryForList(
                        "SELECT * FROM siem_rule_job_events WHERE request_id=?", input.requestId());
        if (!existing.isEmpty()) {
            var e = existing.getFirst();
            if (!id.equals(e.get("job_id"))
                    || !actor.equals(e.get("actor_id"))
                    || !input.reason().trim().equals(e.get("reason")))
                throw new ConflictException("Request ID reused.");
            return j;
        }
        checkVersion(j.ruleId(), input.expectedVersion());
        if (!j.state().equals("UNKNOWN"))
            throw new ConflictException("Only an unconfirmed publication can be reconciled.");
        jdbc.update("UPDATE siem_rule_jobs SET state='PENDING',attempts=0 WHERE id=?", id);
        jdbc.update(
                "INSERT INTO siem_rule_job_events(request_id,job_id,actor_id,reason,created_at)"
                    + " VALUES (?,?,?,?,?)",
                input.requestId(),
                id,
                actor,
                input.reason().trim(),
                LocalDateTime.now(ZoneOffset.UTC));
        changes.record("RULE_JOB",id,0);
        return job(id);
    }

    private Revision byRequest(String id) {
        var ids =
                jdbc.query(
                        "SELECT id FROM siem_rule_revisions WHERE request_id=?",
                        (r, n) -> r.getString(1),
                        id);
        return ids.isEmpty() ? null : revision(ids.getFirst());
    }

    private Revision save(
            String ruleId, JsonNode definition, String actor, String reason, String requestId) {
        String id = "rule-rev-" + UUID.randomUUID();
        jdbc.update(
                "INSERT INTO"
                    + " siem_rule_revisions(id,rule_id,definition_json,definition_hash,author_id,reason,request_id,created_at)"
                    + " VALUES (?,?,?,?,?,?,?,?)",
                id,
                ruleId,
                encode(definition),
                hash(definition),
                actor,
                reason.trim(),
                requestId,
                LocalDateTime.now(ZoneOffset.UTC));
        return revision(id);
    }

    private void ensureCatalog(String id) {
        template(id);
        jdbc.update(
                "INSERT IGNORE INTO siem_rule_catalog(rule_id,updated_at) VALUES (?,?)",
                id,
                LocalDateTime.now(ZoneOffset.UTC));
    }

    private void checkVersion(String id, long version) {
        if (catalog(id).version() != version)
            throw new ConflictException("Rule changed; refresh first.");
    }

    private ObjectNode template(String id) {
        if(RETIRED_WEB.equals(id))return retiredTemplate;
        var t = templates.get(id);
        if (t == null)
            throw new ResourceNotFoundException("Only owned ELK templates are supported.");
        return t;
    }

    private ObjectNode normalize(JsonNode source) {
        if (source == null
                || !source.isObject()
                || encode(source).getBytes(StandardCharsets.UTF_8).length > 32768)
            throw new BadRequestException("Rule definition exceeds supported size or shape.");
        for (String modifier :
                List.of(
                        "timestamp_override",
                        "event_category_override",
                        "rule_name_override",
                        "building_block_type",
                        "data_view_id"))
            if (source.hasNonNull(modifier) && !source.path(modifier).asText().isBlank())
                throw new BadRequestException("External rule modifiers require explicit review.");
        if (source.path("timestamp_override_fallback_disabled").asBoolean(false)
                || !source.path("alert_suppression").isEmpty())
            throw new BadRequestException("External rule modifiers require explicit review.");
        ObjectNode target = json.createObjectNode();
        for (String field :
                List.of(
                        "rule_id",
                        "name",
                        "description",
                        "type",
                        "language",
                        "query",
                        "index",
                        "from",
                        "interval",
                        "severity",
                        "risk_score",
                        "max_signals",
                        "enabled",
                        "filters",
                        "tags",
                        "references",
                        "false_positives",
                        "threat")) if (source.has(field)) target.set(field, source.get(field));
        if (!source.path("actions").isEmpty())
            throw new BadRequestException("Automatic rule actions are not supported.");
        if (!source.path("exceptions_list").isEmpty())
            throw new BadRequestException(
                    "External exception lists require explicit review outside this template"
                        + " editor.");
        for (String passive : List.of("tags", "references", "false_positives", "threat"))
            if (!target.has(passive)) target.set(passive, json.createArrayNode());
        target.set("actions", json.createArrayNode());
        target.put("to", source.path("to").asText("now"));
        if (!target.has("filters")) target.set("filters", json.createArrayNode());
        if (source.has("threshold")) {
            var threshold = target.putObject("threshold");
            threshold.set("field", source.path("threshold").path("field"));
            threshold.put("value", source.path("threshold").path("value").asInt());
            threshold.set(
                    "cardinality",
                    source.path("threshold").has("cardinality")
                            ? source.path("threshold").path("cardinality")
                            : json.createArrayNode());
        }
        return target;
    }

    private Object canonical(JsonNode value) {
        if (value.isObject()) {
            Map<String, Object> m = new TreeMap<>();
            value.fields().forEachRemaining(e -> m.put(e.getKey(), canonical(e.getValue())));
            return m;
        }
        if (value.isArray()) {
            List<Object> a = new ArrayList<>();
            value.forEach(n -> a.add(canonical(n)));
            return a;
        }
        return json.convertValue(value, Object.class);
    }

    private String hash(JsonNode value) {
        try {
            return HexFormat.of()
                    .formatHex(
                            MessageDigest.getInstance("SHA-256")
                                    .digest(json.writeValueAsBytes(canonical(value))));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private JsonNode parse(String value) {
        try {
            return json.readTree(value);
        } catch (Exception e) {
            throw new IllegalStateException("Invalid stored rule definition", e);
        }
    }

    private String encode(JsonNode value) {
        try {
            return json.writeValueAsString(value);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private LocalDateTime time(String table, String id, String field) {
        return jdbc.queryForObject(
                "SELECT " + field + " FROM " + table + " WHERE id=?",
                (r, n) -> r.getObject(1, LocalDateTime.class),
                id);
    }

    private void lock() {
        jdbc.update("UPDATE siem_prevention_policy_lock SET id=id WHERE id=1");
    }

    @jakarta.annotation.PreDestroy
    public void close() {
        executor.shutdownNow();
    }
}
