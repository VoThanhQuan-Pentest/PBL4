package com.flarefitness.backend.service.siem;

import com.flarefitness.backend.exception.*;
import com.flarefitness.backend.security.AuthSessionRegistry;
import com.flarefitness.backend.security.CurrentUserPrincipal;

import jakarta.validation.constraints.*;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.*;
import java.util.*;

/** Durable, bounded demo coordinator. Browser reports can never set a verdict. */
@Service
public class SocValidationService {
    @org.springframework.beans.factory.annotation.Autowired private SocChangeFeed changes;

    public enum Scenario {
        SESSION_REVOKE,
        GUEST
    }

    public enum Kind {
        BASELINE,
        DECOY,
        AFTER_RESPONSE
    }

    public record Start(
            @NotBlank @Pattern(regexp = "[A-Za-z0-9_-]{8,64}") String requestId,
            @NotNull Scenario scenario) {}

    public record Mint(
            @NotBlank @Pattern(regexp = "[A-Za-z0-9_-]{8,64}") String requestId,
            @NotNull Kind kind,
            @NotBlank @Pattern(regexp = "A1|A2|B1|GUEST") String context,
            @NotNull @Min(0) Long expectedVersion) {}

    public record Cancel(@NotNull @Min(0) Long expectedVersion) {}

    public record Challenge(
            String id, String nonce, Kind kind, String context, LocalDateTime expiresAt) {}

    public record ChallengeLookup(String state, Challenge challenge) {}

    public record Observation(
            String kind,
            String context,
            int status,
            String proof,
            String sessionId,
            LocalDateTime at) {}

    public record Run(
            String id,
            String scenario,
            String state,
            String phase,
            String resultCode,
            long version,
            String sourceEventId,
            String incidentId,
            String responseRequestId,
            LocalDateTime createdAt,
            LocalDateTime deadlineAt,
            List<Observation> observations,
            String otelTraceId) {}

    private final JdbcTemplate jdbc;
    private final SocResourceReadiness resources;
    private final AuthSessionRegistry sessions;
    private final SocValidationNonce nonces;
    private final boolean enabled;
    private final String userA, userB;

    public SocValidationService(
            JdbcTemplate jdbc,
            SocResourceReadiness resources,
            AuthSessionRegistry sessions,
            SocValidationNonce nonces,
            @Value("${soc.demo.validation-enabled:false}") boolean enabled,
            @Value("${soc.demo.decoy-enabled:false}") boolean decoy,
            @Value("${soc.demo.fixture-user-a:}") String userA,
            @Value("${soc.demo.fixture-user-b:}") String userB) {
        if (enabled
                && (!decoy
                        || !sessions.available()
                        || userA.isBlank()
                        || userB.isBlank()
                        || userA.equals(userB)))
            throw new IllegalStateException(
                    "Validation requires the decoy, enforced session registry and two distinct"
                        + " fixture users.");
        this.jdbc = jdbc;
        this.resources = resources;
        this.sessions = sessions;
        this.nonces = nonces;
        this.enabled = enabled;
        this.userA = userA;
        this.userB = userB;
    }

    public boolean enabled() {
        return enabled;
    }

    private void requireEnabled() {
        if (!enabled) throw new ResourceNotFoundException("Validation is disabled.");
    }

    private String actor(Authentication auth) {
        if (auth == null
                || !auth.isAuthenticated()
                || !(auth.getPrincipal() instanceof CurrentUserPrincipal p)
                || !Set.of("ROLE_SOC", "ROLE_ADMIN")
                        .contains(CurrentUserPrincipal.toAuthority(p.getUser().getRole())))
            throw new AccessDeniedException("SOC permission required.");
        return ((CurrentUserPrincipal) auth.getPrincipal()).getUser().getId();
    }

    private LocalDateTime now() {
        return LocalDateTime.now(ZoneOffset.UTC);
    }

    private String fixture(String username) {
        var rows =
                jdbc.query(
                        "SELECT id FROM tbl_nguoi_dung WHERE username=? AND is_deleted=FALSE AND"
                            + " LOWER(role) IN ('customer','role_customer','khach hang','khách"
                            + " hàng')",
                        (r, n) -> r.getString(1),
                        username);
        if (rows.size() != 1)
            throw new ConflictException("Configured fixture customer unavailable.");
        return rows.getFirst();
    }

    @Transactional
    public Run start(Start input, Authentication auth) {
        requireEnabled();
        String actor = actor(auth);
        jdbc.update("UPDATE siem_prevention_policy_lock SET id=id WHERE id=1");
        var old =
                SocUtcRows.query(
                        jdbc,
                        "SELECT id,scenario FROM soc_validation_runs WHERE creator_id=? AND"
                            + " request_id=?",
                        actor,
                        input.requestId());
        if (!old.isEmpty()) {
            if (!input.scenario().name().equals(old.getFirst().get("scenario")))
                throw new ConflictException("Request ID reused.");
            return get(old.getFirst().get("id").toString(), auth);
        }
        jdbc.update(
                "UPDATE soc_validation_runs SET"
                    + " state='INCONCLUSIVE',result_code='DEADLINE_EXCEEDED',updated_at=?,version=version+1"
                    + " WHERE state IN ('WAITING','RUNNING') AND deadline_at<=?",
                now(),
                now());
        if (!resources.current().canStart())
            throw new ConflictException("Resource readiness does not permit a new demo.");
        Integer count =
                jdbc.queryForObject(
                        "SELECT COUNT(*) FROM soc_validation_runs WHERE state IN"
                            + " ('WAITING','RUNNING')",
                        Integer.class);
        if (count == null || count > 0)
            throw new ConflictException("Another validation run is active.");
        String a = fixture(userA), b = fixture(userB);
        String id = "validation-" + UUID.randomUUID();
        var at = now();
        jdbc.update(
                "INSERT INTO"
                    + " soc_validation_runs(id,request_id,creator_id,scenario,state,phase,user_a,user_b,created_at,deadline_at,updated_at)"
                    + " VALUES (?,?,?,?,'WAITING','BASELINE',?,?,?,?,?)",
                id,
                input.requestId(),
                actor,
                input.scenario().name(),
                a,
                b,
                at,
                at.plusMinutes(10),
                at);
        changes.record("VALIDATION", id, 0);
        return get(id, auth);
    }

    @Transactional
    public Run get(String id, Authentication auth) {
        requireEnabled();
        var row = owned(id, actor(auth));
        evaluate(row);
        return view(id);
    }

    @Transactional(readOnly = true)
    public List<Run> list(Authentication auth) {
        requireEnabled();
        String owner = actor(auth);
        return jdbc
                .query(
                        "SELECT id FROM soc_validation_runs WHERE creator_id=? ORDER BY created_at"
                            + " DESC,id DESC LIMIT 20",
                        (r, n) -> r.getString(1),
                        owner)
                .stream()
                .map(this::view)
                .toList();
    }

    private Map<String, Object> owned(String id, String actor) {
        var rows =
                SocUtcRows.query(
                        jdbc,
                        "SELECT * FROM soc_validation_runs WHERE id=? AND creator_id=? FOR UPDATE",
                        id,
                        actor);
        if (rows.size() != 1) throw new ResourceNotFoundException("Validation run not found.");
        return rows.getFirst();
    }

    private boolean active(Map<String, Object> row) {
        return Set.of("WAITING", "RUNNING").contains(row.get("state"));
    }

    private void terminal(String id, String state, String code) {
        jdbc.update(
                "UPDATE soc_validation_runs SET"
                    + " state=?,result_code=?,updated_at=?,version=version+1 WHERE id=? AND state"
                    + " IN ('WAITING','RUNNING')",
                state,
                code,
                now(),
                id);
        changes.record("VALIDATION", id, 0);
    }

    @Transactional
    public Run cancel(String id, Cancel input, Authentication auth) {
        requireEnabled();
        var row = owned(id, actor(auth));
        if ("CANCELLED".equals(row.get("state"))) return view(id);
        if (((Number) row.get("version")).longValue() != input.expectedVersion())
            throw new ConflictException("Run changed; refresh first.");
        if (active(row)) terminal(id, "CANCELLED", "OPERATOR_CANCELLED");
        return view(id);
    }

    @Transactional
    public Challenge mint(String id, Mint input, Authentication auth) {
        requireEnabled();
        var row = owned(id, actor(auth));
        evaluate(row);
        row = owned(id, actor(auth));
        if (!active(row)) throw new ConflictException("Run is no longer active.");
        String kind = input.kind().name();
        String context = input.context();
        String nonce = nonces.mint(id, input.requestId(), kind, context);
        var prior =
                SocUtcRows.query(
                        jdbc,
                        "SELECT * FROM soc_validation_challenges WHERE run_id=? AND request_id=?",
                        id,
                        input.requestId());
        if (!prior.isEmpty()) {
            var p = prior.getFirst();
            if (!kind.equals(p.get("kind")) || !context.equals(p.get("context_label")))
                throw new ConflictException("Request ID reused.");
            if (!at(p, "expires_at").isAfter(now()) || p.get("consumed_at") != null)
                throw new ConflictException("Challenge has expired or was consumed.");
            return new Challenge(
                    p.get("id").toString(), nonce, input.kind(), context, at(p, "expires_at"));
        }
        if (((Number) row.get("version")).longValue() != input.expectedVersion())
            throw new ConflictException("Run changed; refresh first.");
        boolean guest = "GUEST".equals(row.get("scenario"));
        if (guest
                ? !"GUEST".equals(context) || input.kind() != Kind.DECOY
                : "GUEST".equals(context))
            throw new BadRequestException("Context is not in this scenario.");
        if (!guest && input.kind() == Kind.DECOY && (!"A1".equals(context) || !baselineReady(id)))
            throw new ConflictException("Three baseline sessions are required.");
        if (input.kind() == Kind.AFTER_RESPONSE && row.get("response_request_id") == null)
            throw new ConflictException("Waiting for a committed human response.");
        if (input.kind() == Kind.BASELINE && row.get("source_event_id") != null)
            throw new ConflictException("Baseline phase has finished.");
        if (observation(id, kind, context) != null)
            throw new ConflictException("This context already has a durable observation.");
        Integer count =
                jdbc.queryForObject(
                        "SELECT COUNT(*) FROM soc_validation_challenges WHERE run_id=?",
                        Integer.class,
                        id);
        if (count == null || count >= 24)
            throw new ConflictException("Run challenge budget exhausted.");
        Integer pending =
                jdbc.queryForObject(
                        "SELECT COUNT(*) FROM soc_validation_challenges WHERE run_id=? AND kind=?"
                            + " AND context_label=? AND consumed_at IS NULL AND expires_at>?",
                        Integer.class,
                        id,
                        kind,
                        context,
                        now());
        if (pending != null && pending > 0)
            throw new ConflictException("A challenge is already outstanding for this context.");
        String challenge = "challenge-" + UUID.randomUUID();
        var expiry = now().plusSeconds(60);
        jdbc.update(
                "INSERT INTO"
                    + " soc_validation_challenges(id,run_id,request_id,kind,context_label,nonce_hash,created_at,expires_at)"
                    + " VALUES (?,?,?,?,?,?,?,?)",
                challenge,
                id,
                input.requestId(),
                kind,
                context,
                SocValidationNonce.hash(nonce),
                now(),
                expiry);
        jdbc.update(
                "UPDATE soc_validation_runs SET state='RUNNING',updated_at=? WHERE id=?",
                now(),
                id);
        return new Challenge(challenge, nonce, input.kind(), context, expiry);
    }

    @Transactional(readOnly = true)
    public ChallengeLookup challenge(String id, String request, Authentication auth) {
        requireEnabled();
        String owner = actor(auth);
        if (request == null || !request.matches("[A-Za-z0-9_-]{8,64}"))
            throw new BadRequestException("Invalid challenge request ID.");
        var runs =
                SocUtcRows.query(
                        jdbc,
                        "SELECT state,deadline_at FROM soc_validation_runs WHERE id=? AND"
                            + " creator_id=?",
                        id,
                        owner);
        if (runs.size() != 1) throw new ResourceNotFoundException("Validation run not found.");
        var rows =
                SocUtcRows.query(
                        jdbc,
                        "SELECT * FROM soc_validation_challenges WHERE run_id=? AND request_id=?",
                        id,
                        request);
        if (rows.size() != 1) throw new ResourceNotFoundException("Challenge request not found.");
        var row = rows.getFirst();
        var run = runs.getFirst();
        if (row.get("consumed_at") != null) return new ChallengeLookup("CONSUMED", null);
        if (!Set.of("WAITING", "RUNNING").contains(run.get("state"))
                || !at(run, "deadline_at").isAfter(now())
                || !at(row, "expires_at").isAfter(now()))
            return new ChallengeLookup("EXPIRED", null);
        String kind = row.get("kind").toString(), context = row.get("context_label").toString();
        return new ChallengeLookup(
                "READY",
                new Challenge(
                        row.get("id").toString(),
                        nonces.mint(id, request, kind, context),
                        Kind.valueOf(kind),
                        context,
                        at(row, "expires_at")));
    }

    private Map<String, Object> observation(String id, String kind, String context) {
        var rows =
                SocUtcRows.query(
                        jdbc,
                        "SELECT * FROM soc_validation_observations WHERE run_id=? AND kind=? AND"
                            + " context_label=? ORDER BY observed_at,challenge_id LIMIT 1",
                        id,
                        kind,
                        context);
        return rows.isEmpty() ? null : rows.getFirst();
    }

    private boolean baselineReady(String id) {
        for (String label : List.of("A1", "A2", "B1")) {
            var obs = observation(id, "BASELINE", label);
            if (obs == null || !"ACCEPTED".equals(obs.get("proof_code"))) return false;
        }
        return !Objects.equals(
                observation(id, "BASELINE", "A1").get("session_id"),
                observation(id, "BASELINE", "A2").get("session_id"));
    }

    private void evaluate(Map<String, Object> row) {
        if (!active(row)) return;
        String id = row.get("id").toString();
        if (!at(row, "deadline_at").isAfter(now())) {
            terminal(id, "INCONCLUSIVE", "DEADLINE_EXCEEDED");
            return;
        }
        if (resources.current().stopGeneration()) {
            terminal(id, "INCONCLUSIVE", "RESOURCE_UNAVAILABLE");
            return;
        }
        if (!"GUEST".equals(row.get("scenario"))) {
            for (String label : List.of("A1", "A2", "B1")) {
                var baseline = observation(id, "BASELINE", label);
                if (baseline != null && !"ACCEPTED".equals(baseline.get("proof_code"))) {
                    terminal(id, "FAILED", "BASELINE_NOT_ACCEPTED");
                    return;
                }
            }
        }
        var decoy = observation(id, "DECOY", "GUEST".equals(row.get("scenario")) ? "GUEST" : "A1");
        if (decoy == null) return;
        if (!"DECOY_RECORDED".equals(decoy.get("proof_code"))) {
            terminal(id, "FAILED", "DECOY_SOURCE_MISMATCH");
            return;
        }
        Object source = decoy.get("source_event_id");
        var links =
                SocUtcRows.query(
                        jdbc,
                        "SELECT incident_id FROM siem_incident_source_events WHERE rule_id=? AND"
                            + " event_id=?",
                        SocDecoyLineage.RULE,
                        source);
        if (links.isEmpty()) {
            if (at(decoy, "observed_at").plusSeconds(180).isBefore(now()))
                terminal(id, "INCONCLUSIVE", "ELK_DEADLINE_EXCEEDED");
            return;
        }
        String incident = links.getFirst().get("incident_id").toString();
        jdbc.update(
                "UPDATE soc_validation_runs SET"
                    + " source_event_id=?,incident_id=?,phase='HUMAN_RESPONSE',phase_deadline_at=?,updated_at=?,version=version+1"
                    + " WHERE id=? AND source_event_id IS NULL",
                source,
                incident,
                now().plusMinutes(5),
                now(),
                id);
        if ("GUEST".equals(row.get("scenario"))) {
            Integer accounts =
                    jdbc.queryForObject(
                            "SELECT COUNT(*) FROM siem_incident_source_events l JOIN"
                                + " siem_security_events e ON BINARY e.id=BINARY l.event_id WHERE"
                                + " l.incident_id=? AND (e.actor_user_id IS NOT NULL OR"
                                + " e.source_session_id IS NOT NULL OR"
                                + " e.source_identity_kind<>'GUEST')",
                            Integer.class,
                            incident);
            terminal(
                    id,
                    accounts != null && accounts == 0 ? "PASSED" : "FAILED",
                    accounts != null && accounts == 0
                            ? "GUEST_HAS_NO_RESPONSE_TARGET"
                            : "GUEST_TARGET_LEAK");
            return;
        }
        var baseline = observation(id, "BASELINE", "A1");
        if (!baselineReady(id) || baseline == null) {
            terminal(id, "FAILED", "BASELINE_INVALID");
            return;
        }
        var actions =
                SocUtcRows.query(
                        jdbc,
                        "SELECT request_id,created_at FROM siem_single_session_revocations WHERE"
                            + " incident_id=? AND session_id=? AND target_user_id=? AND"
                            + " actor_user_id=? AND created_at>=? ORDER BY created_at,request_id"
                            + " LIMIT 1",
                        incident,
                        baseline.get("session_id"),
                        row.get("user_a"),
                        row.get("creator_id"),
                        decoy.get("observed_at"));
        if (actions.isEmpty()) {
            // A visible case gives the human five minutes, independently of the native-rule delay.
            if (row.get("phase_deadline_at") != null
                    && at(row, "phase_deadline_at").isBefore(now()))
                terminal(id, "INCONCLUSIVE", "HUMAN_RESPONSE_TIMEOUT");
            return;
        }
        String operation = actions.getFirst().get("request_id").toString();
        jdbc.update(
                "UPDATE soc_validation_runs SET"
                    + " response_request_id=?,phase='AFTER_RESPONSE',updated_at=?,version=version+1"
                    + " WHERE id=? AND response_request_id IS NULL",
                operation,
                now(),
                id);
        for (String label : List.of("A1", "A2", "B1")) {
            var after = observation(id, "AFTER_RESPONSE", label);
            if (after == null) return;
            var before = observation(id, "BASELINE", label);
            String expected = "A1".equals(label) ? "SINGLE_SESSION_REVOKED" : "ACCEPTED";
            if (!expected.equals(after.get("proof_code"))
                    || !Objects.equals(before.get("session_id"), after.get("session_id"))
                    || !Objects.equals(before.get("auth_version"), after.get("auth_version"))
                    || at(after, "observed_at").isBefore(at(actions.getFirst(), "created_at"))
                    || "A1".equals(label) && !operation.equals(after.get("response_request_id"))) {
                terminal(id, "FAILED", "SESSION_ISOLATION_ASSERTION_FAILED");
                return;
            }
        }
        terminal(id, "PASSED", "SINGLE_SESSION_ISOLATION_PROVEN");
    }

    static LocalDateTime at(Map<String, Object> row, String key) {
        Object value = row.get(key);
        if (!(value instanceof LocalDateTime time))
            throw new IllegalStateException("Invalid UTC clock value.");
        return time;
    }

    private Run view(String id) {
        var row = SocUtcRows.one(jdbc, "SELECT * FROM soc_validation_runs WHERE id=?", id);
        var observations =
                jdbc.query(
                        "SELECT kind,context_label,http_status,proof_code,session_id,observed_at"
                            + " FROM soc_validation_observations WHERE run_id=? ORDER BY"
                            + " observed_at,challenge_id LIMIT 24",
                        (r, n) ->
                                new Observation(
                                        r.getString(1),
                                        r.getString(2),
                                        r.getInt(3),
                                        r.getString(4),
                                        r.getString(5),
                                        r.getObject(6, LocalDateTime.class)),
                        id);
        return new Run(
                id,
                row.get("scenario").toString(),
                row.get("state").toString(),
                row.get("phase").toString(),
                (String) row.get("result_code"),
                ((Number) row.get("version")).longValue(),
                (String) row.get("source_event_id"),
                (String) row.get("incident_id"),
                (String) row.get("response_request_id"),
                at(row, "created_at"),
                at(row, "deadline_at"),
                observations,
                row.get("source_event_id") == null
                        ? null
                        : jdbc.queryForObject(
                                "SELECT otel_trace_id FROM siem_security_events WHERE id=?",
                                String.class,
                                row.get("source_event_id")));
    }
}
