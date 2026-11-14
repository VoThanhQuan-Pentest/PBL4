package com.flarefitness.backend.service.siem;

import com.flarefitness.backend.entity.siem.*;
import com.flarefitness.backend.exception.*;
import com.flarefitness.backend.repository.siem.*;
import com.flarefitness.backend.security.*;

import jakarta.validation.constraints.*;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.*;
import java.util.*;

@Service
public class SiemDesktopV2Service {
    @org.springframework.beans.factory.annotation.Autowired private SocChangeFeed changes;
    @org.springframework.beans.factory.annotation.Autowired
    private SiemPreventionService prevention;

    private final JdbcTemplate jdbc;
    private final SiemIncidentRepository incidents;
    private final SiemIngestionCheckpointRepository checkpoints;
    private final SiemWorkspaceService workspace;
    private final AuthSessionRegistry sessions;
    private final SiemV2EvidenceService evidence;
    private final SiemElasticGateway elastic;
    private final SiemSyncWorker sync;

    public SiemDesktopV2Service(
            JdbcTemplate jdbc,
            SiemIncidentRepository incidents,
            SiemIngestionCheckpointRepository checkpoints,
            SiemWorkspaceService workspace,
            AuthSessionRegistry sessions,
            SiemV2EvidenceService evidence,
            SiemElasticGateway elastic,
            SiemSyncWorker sync) {
        this.jdbc = jdbc;
        this.incidents = incidents;
        this.checkpoints = checkpoints;
        this.workspace = workspace;
        this.sessions = sessions;
        this.evidence = evidence;
        this.elastic = elastic;
        this.sync = sync;
    }

    public record Diagnostics(
            String state,
            LocalDateTime lastSyncSuccess,
            LocalDateTime scanUntil,
            Long oldestUnexportedAgeSeconds,
            long unexportedEvents,
            boolean singleSessionResponse,
            String minimumRollbackAuthVersion) {}

    @Transactional(readOnly = true)
    public Diagnostics diagnostics() {
        var c = checkpoints.findByStreamName(SiemStatusService.ALERT_STREAM).orElse(null);
        var last = c == null ? null : c.getLastSuccessAt();
        String state =
                !elastic.isEnabled()
                        ? "PIPELINE_DISABLED"
                        : !elastic.isAvailable()
                                ? "ELK_UNREACHABLE"
                                : sync.catchingUp()
                                        ? "CATCHING_UP"
                                        : last == null
                                                        || last.isBefore(
                                                                LocalDateTime.now(ZoneOffset.UTC)
                                                                        .minusSeconds(90))
                                                ? "SYNC_STALE"
                                                : "READY";
        var age =
                jdbc.queryForObject(
                        "SELECT TIMESTAMPDIFF(SECOND,MIN(event_timestamp),UTC_TIMESTAMP(6)) FROM"
                            + " siem_security_events WHERE exported_at IS NULL",
                        Long.class);
        long pending =
                jdbc.queryForObject(
                        "SELECT COUNT(*) FROM siem_security_events WHERE exported_at IS NULL",
                        Long.class);
        return new Diagnostics(
                state,
                last,
                c == null ? null : c.getScanUntil(),
                age,
                pending,
                sessions.available(),
                "soc-desktop-v2-session-enforcement");
    }

    public record Investigation(
            String incidentId,
            String previousIncidentId,
            List<SiemV2EvidenceService.Snapshot> snapshots,
            boolean hasMoreSnapshots,
            String evidenceStatus,
            List<Group> groups) {}

    @Transactional(readOnly = true)
    public Investigation investigation(String id) {
        var i = incident(id);
        var snapshots = evidence.list(id);
        long count =
                jdbc.queryForObject(
                        "SELECT COUNT(*) FROM siem_evidence_snapshots WHERE incident_id=?",
                        Long.class,
                        id);
        var groupIds =
                jdbc.query(
                        "SELECT group_id FROM siem_incident_group_members WHERE incident_id=?",
                        (r, n) -> r.getString(1),
                        id);
        return new Investigation(
                id,
                i.getPreviousIncidentId(),
                snapshots,
                count > snapshots.size(),
                snapshots.isEmpty() ? "NO_RETAINED_EVIDENCE" : "AVAILABLE",
                groupIds.stream().map(this::group).toList());
    }

    public record SessionPage(
            List<AuthSessionRegistry.Session> content,
            int page,
            int size,
            boolean hasNext,
            String coverage,
            boolean responseEnabled,
            String sourceSessionId) {}

    @Transactional(readOnly = true)
    public SessionPage sessions(String id, String account, int page, int size) {
        workspace.resolveResponseAccount(id, account);
        String source=workspace.sourceSession(id);
        var rows = sessions.list(account, page, size,source);
        boolean more =
                (long) (page + 1) * size
                        < jdbc.queryForObject(
                                "SELECT COUNT(*) FROM auth_sessions WHERE user_id=?",
                                Long.class,
                                account);
        return new SessionPage(
                rows.stream().limit(size).toList(),
                page,
                size,
                more,
                "OBSERVED_SESSIONS",
                sessions.available(),
                source);
    }

    public record Revoke(
            @NotNull @Min(0) Long expectedVersion,
            @NotBlank @Pattern(regexp = "[A-Za-z0-9_-]{8,64}") String requestId,
            @NotBlank @Size(min = 10, max = 2000) String reason,
            @NotBlank @Size(max = 64) String targetUserId) {}

    public record Response(
            String requestId,
            String incidentId,
            String targetUserId,
            String sessionId,
            String state) {}

    @Transactional
    public Response revoke(
            String id, String sessionId, Revoke request, Authentication authentication) {
        String actor = actor(authentication);
        if (!sessions.available())
            throw new ConflictException("Single-session response is not enabled.");
        lock();
        var prior =
                jdbc.queryForList(
                        "SELECT * FROM siem_single_session_revocations WHERE request_id=?",
                        request.requestId());
        if (!prior.isEmpty()) {
            var p = prior.getFirst();
            if (!id.equals(p.get("incident_id"))
                    || !sessionId.equals(p.get("session_id"))
                    || !request.targetUserId().equals(p.get("target_user_id"))
                    || !actor.equals(p.get("actor_user_id"))
                    || !reason(request.reason()).equals(p.get("reason")))
                throw new ConflictException("Request ID reused for a different response.");
            return new Response(
                    request.requestId(), id, request.targetUserId(), sessionId, "APPLIED");
        }
        var i = incident(id);
        if (!Objects.equals(i.getVersion(), request.expectedVersion()))
            throw new ConflictException("Incident changed; refresh first.");
        if (i.getStatus() != IncidentStatus.IN_PROGRESS || !actor.equals(i.getAssigneeUserId()))
            throw new AccessDeniedException("Claim the incident before revoking a session.");
        var resolved = workspace.resolveResponseAccount(id, request.targetUserId());
        workspace.requireSourceSession(id, sessionId);
        sessions.lockUser(resolved.id());
        evidence.responseAccount(id, resolved.id(), resolved.eventId());
        sessions.revokeOne(sessionId, resolved.id(), reason(request.reason()));
        var now = LocalDateTime.now(ZoneOffset.UTC);
        jdbc.update(
                "INSERT INTO"
                    + " siem_single_session_revocations(request_id,incident_id,session_id,target_user_id,actor_user_id,reason,created_at)"
                    + " VALUES (?,?,?,?,?,?,?)",
                request.requestId(),
                id,
                sessionId,
                resolved.id(),
                actor,
                reason(request.reason()),
                now);
        jdbc.update(
                "INSERT INTO"
                    + " siem_incident_history(id,incident_id,actor_user_id,action,detail,ngay_tao)"
                    + " VALUES (?,?,?,'CUSTOMER_SESSION_REVOKED',?,?)",
                "history-" + UUID.randomUUID(),
                id,
                actor,
                reason(request.reason()) + " · session " + sessionId,
                now);
        i.setUpdatedAt(now);
        incidents.saveAndFlush(i);
        if(changes!=null)changes.record("SESSION_RESPONSE",id,i.getVersion());
        return new Response(request.requestId(), id, resolved.id(), sessionId, "APPLIED");
    }

    public record Group(String id, String name, long version, List<String> incidentIds) {}

    public record CreateGroup(
            @NotBlank @Size(max = 120) String name,
            @NotBlank @Pattern(regexp = "[A-Za-z0-9_-]{8,64}") String requestId,
            @NotBlank @Size(min = 10, max = 2000) String reason) {}

    public record Member(
            @NotNull @Min(0) Long expectedVersion,
            @NotBlank @Size(max = 64) String incidentId,
            @NotBlank @Pattern(regexp = "LINK|UNLINK") String action,
            @NotBlank @Pattern(regexp = "[A-Za-z0-9_-]{8,64}") String requestId,
            @NotBlank @Size(min = 10, max = 2000) String reason) {}

    @Transactional
    public Group createGroup(CreateGroup input, Authentication authentication) {
        String actor = actor(authentication);
        lock();
        var old =
                jdbc.queryForList(
                        "SELECT id,name,created_by,create_reason FROM siem_incident_groups WHERE"
                            + " create_request_id=?",
                        input.requestId());
        if (!old.isEmpty()) {
            var r = old.getFirst();
            if (!actor.equals(r.get("created_by"))
                    || !input.name().trim().equals(r.get("name"))
                    || !reason(input.reason()).equals(r.get("create_reason")))
                throw new ConflictException("Request ID reused.");
            return group(r.get("id").toString());
        }
        var now = LocalDateTime.now(ZoneOffset.UTC);
        String id = "group-" + UUID.randomUUID();
        jdbc.update(
                "INSERT INTO"
                    + " siem_incident_groups(id,name,created_by,create_request_id,create_reason,created_at,updated_at)"
                    + " VALUES (?,?,?,?,?,?,?)",
                id,
                input.name().trim(),
                actor,
                input.requestId(),
                reason(input.reason()),
                now,
                now);
        return group(id);
    }

    @Transactional
    public Group member(String id, Member input, Authentication authentication) {
        String actor = actor(authentication);
        lock();
        var old =
                jdbc.queryForList(
                        "SELECT * FROM siem_group_operations WHERE request_id=?",
                        input.requestId());
        if (!old.isEmpty()) {
            var p = old.getFirst();
            if (!id.equals(p.get("group_id"))
                    || !actor.equals(p.get("actor_id"))
                    || !input.incidentId().equals(p.get("incident_id"))
                    || !input.action().equals(p.get("action"))
                    || !reason(input.reason()).equals(p.get("reason")))
                throw new ConflictException("Request ID reused.");
            return group(id);
        }
        var g = group(id);
        if (g.version() != input.expectedVersion())
            throw new ConflictException("Group changed; refresh first.");
        incident(input.incidentId());
        if ("LINK".equals(input.action())) {
            var memberships =
                    jdbc.queryForList(
                            "SELECT group_id FROM siem_incident_group_members WHERE incident_id=?",
                            input.incidentId());
            if (!memberships.isEmpty())
                throw new ConflictException("Incident already belongs to a group.");
            if (g.incidentIds().size() >= 100)
                throw new BadRequestException("A group supports at most 100 incidents.");
            jdbc.update(
                    "INSERT INTO siem_incident_group_members(group_id,incident_id,linked_at) VALUES"
                        + " (?,?,?)",
                    id,
                    input.incidentId(),
                    LocalDateTime.now(ZoneOffset.UTC));
        } else if (jdbc.update(
                        "DELETE FROM siem_incident_group_members WHERE group_id=? AND"
                            + " incident_id=?",
                        id,
                        input.incidentId())
                != 1) throw new ConflictException("Incident is not a member.");
        jdbc.update(
                "UPDATE siem_incident_groups SET version=version+1,updated_at=? WHERE id=?",
                LocalDateTime.now(ZoneOffset.UTC),
                id);
        jdbc.update(
                "INSERT INTO"
                    + " siem_group_operations(request_id,group_id,incident_id,action,actor_id,reason,created_at)"
                    + " VALUES (?,?,?,?,?,?,?)",
                input.requestId(),
                id,
                input.incidentId(),
                input.action(),
                actor,
                reason(input.reason()),
                LocalDateTime.now(ZoneOffset.UTC));
        return group(id);
    }

    @Transactional(readOnly = true)
    public com.flarefitness.backend.dto.common.PageResponse<Group> groups(int page, int size) {
        if (page < 0 || page > 10000 || size < 1 || size > 100)
            throw new BadRequestException("Invalid group page.");
        long total = jdbc.queryForObject("SELECT COUNT(*) FROM siem_incident_groups", Long.class);
        var rows =
                jdbc
                        .query(
                                "SELECT id FROM siem_incident_groups ORDER BY updated_at DESC,id"
                                    + " LIMIT ? OFFSET ?",
                                (r, n) -> r.getString(1),
                                size,
                                page * size)
                        .stream()
                        .map(this::group)
                        .toList();
        return new com.flarefitness.backend.dto.common.PageResponse<>(
                rows,
                page,
                size,
                total,
                (int) ((total + size - 1) / size),
                (long) (page + 1) * size < total);
    }

    public Group group(String id) {
        var rows =
                jdbc.queryForList(
                        "SELECT id,name,version FROM siem_incident_groups WHERE id=?", id);
        if (rows.isEmpty()) throw new ResourceNotFoundException("Investigation group not found.");
        var r = rows.getFirst();
        return new Group(
                id,
                r.get("name").toString(),
                ((Number) r.get("version")).longValue(),
                jdbc.query(
                        "SELECT incident_id FROM siem_incident_group_members WHERE group_id=? ORDER"
                            + " BY linked_at,incident_id",
                        (rs, n) -> rs.getString(1),
                        id));
    }

    public record Operation(String requestId, String state, String resultId) {}

    @Transactional(readOnly = true)
    public Operation operation(String requestId, Authentication authentication) {
        String actor = actor(authentication);
        if (!requestId.matches("[A-Za-z0-9_-]{8,64}"))
            throw new BadRequestException("Invalid request ID.");
        for (String table :
                List.of(
                        "siem_single_session_revocations",
                        "siem_response_actions",
                        "siem_containment_actions",
                        "siem_v2_operations")) {
            String actorColumn = table.equals("siem_v2_operations") ? "actor_id" : "actor_user_id";
            var rows =
                    jdbc.queryForList(
                            "SELECT * FROM "
                                    + table
                                    + " WHERE request_id=? AND "
                                    + actorColumn
                                    + "=?",
                            requestId,
                            actor);
            if (!rows.isEmpty()) {
                var row = rows.getFirst();
                Object id =
                        row.get(
                                table.equals("siem_v2_operations")
                                        ? "result_id"
                                        : table.equals("siem_single_session_revocations")
                                                ? "session_id"
                                                : "id");
                String state = row.get("status") == null ? "APPLIED" : row.get("status").toString();
                if (table.equals("siem_v2_operations") && "IP_BLOCK".equals(row.get("action"))) {
                    long ack =
                            jdbc.queryForObject(
                                    "SELECT COUNT(*) FROM siem_ip_blocks b JOIN"
                                        + " siem_prevention_policies p ON p.version=CASE WHEN"
                                        + " b.revoked_at IS NULL THEN b.published_policy_version"
                                        + " ELSE b.revoke_policy_version END WHERE b.id=? AND"
                                        + " p.acknowledged_at IS NOT NULL",
                                    Long.class,
                                    id.toString());
                    if (ack == 0) state = "PENDING_ACK";
                }
                return new Operation(requestId, state, id.toString());
            }
        }
        var ipRevocations =
                jdbc.queryForList(
                        "SELECT target_id FROM siem_response_requests WHERE request_id=? AND"
                            + " actor_user_id=?",
                        requestId,
                        actor);
        if (!ipRevocations.isEmpty()) {
            String block = ipRevocations.getFirst().get("target_id").toString();
            long ack =
                    jdbc.queryForObject(
                            "SELECT COUNT(*) FROM siem_ip_blocks b JOIN siem_prevention_policies p"
                                + " ON p.version=b.revoke_policy_version WHERE b.id=? AND"
                                + " p.acknowledged_at IS NOT NULL",
                            Long.class,
                            block);
            return new Operation(requestId, ack > 0 ? "RELEASED" : "PENDING_ACK", block);
        }
        var released =
                jdbc.queryForList(
                        "SELECT id FROM siem_containment_actions WHERE release_request_id=? AND"
                            + " release_actor_user_id=?",
                        requestId,
                        actor);
        if (!released.isEmpty())
            return new Operation(requestId, "APPLIED", released.getFirst().get("id").toString());
        var createdGroups =
                jdbc.queryForList(
                        "SELECT id FROM siem_incident_groups WHERE create_request_id=? AND"
                            + " created_by=?",
                        requestId,
                        actor);
        if (!createdGroups.isEmpty())
            return new Operation(
                    requestId, "APPLIED", createdGroups.getFirst().get("id").toString());
        for (String table :
                List.of(
                        "siem_group_operations",
                        "siem_rule_jobs",
                        "siem_rule_revisions",
                        "siem_rule_job_events")) {
            String owner = table.equals("siem_rule_revisions") ? "author_id" : "actor_id";
            var rows =
                    jdbc.queryForList(
                            "SELECT * FROM " + table + " WHERE request_id=? AND " + owner + "=?",
                            requestId,
                            actor);
            if (!rows.isEmpty()) {
                var row = rows.getFirst();
                String state =
                        table.equals("siem_rule_jobs")
                                ? row.get("state").toString()
                                : table.equals("siem_rule_job_events")
                                        ? jobState(row.get("job_id").toString())
                                        : "APPLIED";
                String result =
                        table.equals("siem_group_operations")
                                ? row.get("group_id").toString()
                                : table.equals("siem_rule_job_events")
                                        ? row.get("job_id").toString()
                                        : row.get("id").toString();
                return new Operation(requestId, state, result);
            }
        }
        return new Operation(requestId, "UNKNOWN", null);
    }

    public record IpRequest(
            @NotBlank @Size(max = 45) String ipAddress,
            @NotBlank @Size(min = 10, max = 500) String reason,
            @NotNull @Min(1) @Max(1440) Long durationMinutes,
            @Size(max = 64) String incidentId,
            @NotBlank @Pattern(regexp = "[A-Za-z0-9_-]{8,64}") String requestId) {}

    @Transactional
    public com.flarefitness.backend.dto.siem.PreventionDtos.IpBlock block(
            IpRequest input, Authentication auth) {
        String actor = actor(auth);
        lock();
        String payload;
        try {
            payload =
                    new com.fasterxml.jackson.databind.ObjectMapper()
                            .writeValueAsString(
                                    java.util.Arrays.asList(
                                            input.ipAddress().trim(),
                                            reason(input.reason()),
                                            input.durationMinutes(),
                                            input.incidentId()));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
        String hash;
        try {
            hash =
                    HexFormat.of()
                            .formatHex(
                                    java.security.MessageDigest.getInstance("SHA-256")
                                            .digest(
                                                    payload.getBytes(
                                                            java.nio.charset.StandardCharsets
                                                                    .UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
        var prior =
                jdbc.queryForList(
                        "SELECT * FROM siem_v2_operations WHERE request_id=?", input.requestId());
        if (!prior.isEmpty()) {
            var p = prior.getFirst();
            if (!actor.equals(p.get("actor_id"))
                    || !hash.equals(p.get("payload_hash"))
                    || !"IP_BLOCK".equals(p.get("action")))
                throw new ConflictException("Request ID reused.");
            return prevention.blockById(p.get("result_id").toString(), auth);
        }
        var block =
                prevention.createIpBlock(
                        new com.flarefitness.backend.dto.siem.PreventionDtos.CreateIpBlock(
                                input.ipAddress(),
                                input.reason(),
                                input.durationMinutes(),
                                input.incidentId()),
                        auth);
        jdbc.update(
                "INSERT INTO"
                    + " siem_v2_operations(request_id,actor_id,action,payload_hash,result_id,created_at)"
                    + " VALUES (?,?,'IP_BLOCK',?,?,?)",
                input.requestId(),
                actor,
                hash,
                block.id(),
                LocalDateTime.now(ZoneOffset.UTC));
        return block;
    }

    private String jobState(String id) {
        return jdbc.queryForObject("SELECT state FROM siem_rule_jobs WHERE id=?", String.class, id);
    }

    private SiemIncident incident(String id) {
        return incidents
                .findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("Incident not found."));
    }

    private void lock() {
        jdbc.update("UPDATE siem_prevention_policy_lock SET id=id WHERE id=1");
    }

    public static String reason(String value) {
        if (value == null || value.trim().length() < 10 || value.trim().length() > 2000)
            throw new BadRequestException("A specific reason of 10–2000 characters is required.");
        return value.trim();
    }

    public static String actor(Authentication authentication) {
        if (authentication == null
                || !(authentication.getPrincipal() instanceof CurrentUserPrincipal p)
                || !Set.of("ROLE_SOC", "ROLE_ADMIN")
                        .contains(CurrentUserPrincipal.toAuthority(p.getUser().getRole())))
            throw new AccessDeniedException("SOC permission required.");
        return p.getUser().getId();
    }
}
