package com.flarefitness.backend.service.siem;

import com.flarefitness.backend.security.*;

import jakarta.servlet.http.*;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.*;
import java.util.*;

/** Observes real filter outcomes. JWT inspection here never authenticates a denied request. */
@Service
public class SocValidationObservation {
    @org.springframework.beans.factory.annotation.Autowired private SocChangeFeed changes;
    public static final String SOURCE_EVENT = SocValidationObservation.class.getName() + ".event";
    private final JdbcTemplate jdbc;
    private final JwtTokenService jwt;
    private final SocValidationService validation;
    private final String cookieName;

    public SocValidationObservation(
            JdbcTemplate jdbc,
            JwtTokenService jwt,
            SocValidationService validation,
            @Value("${app.security.auth-cookie-name}") String cookieName) {
        this.jdbc = jdbc;
        this.jwt = jwt;
        this.validation = validation;
        this.cookieName = cookieName;
    }

    private String token(HttpServletRequest request) {
        // Match the authentication filter's precedence; never log this value.
        String bearer = request.getHeader("Authorization");
        if (bearer != null && bearer.startsWith("Bearer ")) return bearer.substring(7);
        if (request.getCookies() != null)
            for (var cookie : request.getCookies())
                if (cookieName.equals(cookie.getName())) return cookie.getValue();
        return null;
    }

    @Transactional
    public void observe(HttpServletRequest request, int status) {
        if (!validation.enabled()) return;
        String nonce = request.getHeader("X-Flare-Validation-Challenge");
        if (nonce == null || !nonce.matches("[0-9a-f]{64}")) return;
        var challenges =
                SocUtcRows.query(
                        jdbc,
                        "SELECT * FROM soc_validation_challenges WHERE nonce_hash=?",
                        SocValidationNonce.hash(nonce));
        if (challenges.size() != 1) return;
        var challenge = challenges.getFirst();
        String runId = challenge.get("run_id").toString();
        var runs =
                SocUtcRows.query(
                        jdbc, "SELECT * FROM soc_validation_runs WHERE id=? FOR UPDATE", runId);
        if (runs.size() != 1) return;
        var run = runs.getFirst();
        var now = LocalDateTime.now(ZoneOffset.UTC);
        if (!Set.of("WAITING", "RUNNING").contains(run.get("state"))
                || !SocValidationService.at(run, "deadline_at").isAfter(now)) return;
        if (!"GET".equals(request.getMethod())) return;
        var selected = SocDecoy.at(request.getRequestURI());
        boolean decoy = selected != null;
        String kind = challenge.get("kind").toString(),
                label = challenge.get("context_label").toString();
        boolean autoIp = "AUTO_IP_BLOCK".equals(run.get("scenario"));
        if (!autoIp && "DECOY".equals(kind)) {
            if (!decoy || !selected.name().equals(SocDecoy.storedId(run.get("decoy_id")))) return;
        } else if (!"/api/demo/validation-probe".equals(request.getRequestURI())) return;
        if (jdbc.update(
                        "UPDATE soc_validation_challenges SET consumed_at=? WHERE id=? AND"
                                + " consumed_at IS NULL AND expires_at>?",
                        now,
                        challenge.get("id"),
                        now)
                != 1) return;
        String user = null, session = null, proof = "TOKEN_INVALID", operation = null, event = null;
        Long version = null;
        String token = token(request);
        var auth = SecurityContextHolder.getContext().getAuthentication();
        boolean accepted =
                auth != null
                        && auth.isAuthenticated()
                        && auth.getPrincipal() instanceof CurrentUserPrincipal;
        if (token != null && jwt.isValid(token)) {
            user = jwt.extractUserId(token);
            version = jwt.extractAuthVersion(token);
            var rows =
                    SocUtcRows.query(
                            jdbc,
                            """
                            SELECT s.id,s.state,s.auth_version,s.expires_at,u.auth_version AS current_version
                            FROM auth_sessions s JOIN tbl_nguoi_dung u ON BINARY u.id=BINARY s.user_id
                            WHERE s.token_fingerprint=? AND s.user_id=?
                            """,
                            TokenFingerprint.sha256(token),
                            user);
            if (rows.size() == 1) {
                var row = rows.getFirst();
                session = row.get("id").toString();
                boolean sameVersion =
                        ((Number) row.get("current_version")).longValue() == version
                                && ((Number) row.get("auth_version")).longValue() == version;
                boolean live = SocValidationService.at(row, "expires_at").isAfter(now);
                if (status == 200
                        && accepted
                        && user.equals(
                                ((CurrentUserPrincipal) auth.getPrincipal()).getUser().getId())
                        && "ACTIVE".equals(row.get("state"))
                        && sameVersion
                        && live) proof = "ACCEPTED";
                else if (status == 401
                        && "REVOKED".equals(row.get("state"))
                        && sameVersion
                        && live) {
                    var actions =
                            SocUtcRows.query(
                                    jdbc,
                                    "SELECT request_id FROM siem_single_session_revocations WHERE"
                                        + " session_id=? AND target_user_id=? AND incident_id=? AND"
                                        + " created_at<=? ORDER BY created_at DESC LIMIT 1",
                                    session,
                                    user,
                                    run.get("incident_id"),
                                    now);
                    if ("AUTO_SESSION_REVOKE".equals(run.get("scenario")))
                        actions =
                                SocUtcRows.query(
                                        jdbc,
                                        "SELECT id AS request_id FROM soc_automation_decisions"
                                            + " WHERE session_id=? AND target_type='SESSION' AND"
                                            + " target=? AND incident_id=? AND"
                                            + " action='REVOKE_SESSION' AND state='APPLIED' AND"
                                            + " created_at<=? ORDER BY created_at DESC LIMIT 1",
                                        run.get("automation_session_id"),
                                        session,
                                        run.get("incident_id"),
                                        now);
                    if (actions.size() == 1) {
                        proof = "SINGLE_SESSION_REVOKED";
                        operation = actions.getFirst().get("request_id").toString();
                    } else proof = "DENIAL_NOT_SPECIFIC";
                } else proof = "REQUEST_NOT_ACCEPTED";
            } else proof = "SESSION_UNKNOWN";
        }
        String expected =
                "B1".equals(label) ? (String) run.get("user_b") : (String) run.get("user_a");
        if ("GUEST".equals(label)) {
            if (accepted || token != null) proof = "GUEST_HAS_IDENTITY";
            else proof = "GUEST";
        } else if (!Objects.equals(user, expected)) proof = "FIXTURE_IDENTITY_MISMATCH";
        if (decoy) {
            Object reference = request.getAttribute(SOURCE_EVENT);
            if (reference instanceof String source) {
                var events =
                        SocUtcRows.query(
                                jdbc,
                                "SELECT actor_user_id,source_session_id,source_identity_kind,decoy_id,trace_id FROM"
                                    + " siem_security_events WHERE id=? AND action='DECOY_ACCESS'",
                                source);
                if (events.size() == 1 && status == 404) {
                    var row = events.getFirst();
                    boolean valid =
                            "GUEST".equals(label)
                                    ? "GUEST".equals(proof)
                                            && "GUEST".equals(row.get("source_identity_kind"))
                                            && row.get("actor_user_id") == null
                                            && row.get("source_session_id") == null
                                    : accepted
                                            && Objects.equals(expected, user)
                                            && Objects.equals(user, row.get("actor_user_id"))
                                            && session != null
                                            && session.equals(row.get("source_session_id"))
                                            && "AUTHENTICATED"
                                                    .equals(row.get("source_identity_kind"));
                    var before =
                            SocUtcRows.query(
                                    jdbc,
                                    "SELECT session_id FROM soc_validation_observations WHERE"
                                            + " run_id=? AND kind='BASELINE' AND context_label='A1'"
                                            + " ORDER BY observed_at,challenge_id LIMIT 1",
                                    runId);
                    if (!"GUEST".equals(label)
                            && (before.size() != 1
                                    || !Objects.equals(
                                            session, before.getFirst().get("session_id"))))
                        valid = false;
                    if (valid && selected.name().equals(SocDecoy.storedId(row.get("decoy_id")))
                            && row.get("trace_id") != null && row.get("trace_id").equals(org.slf4j.MDC.get("traceId"))) {
                        proof = "DECOY_RECORDED";
                        event = source;
                    } else proof = "DECOY_SOURCE_MISMATCH";
                }
            }
        }
        if (autoIp && "DECOY".equals(kind) && "ACCEPTED".equals(proof))
            proof = "ATTACK_REQUEST_ACCEPTED";
        jdbc.update(
                "INSERT INTO"
                    + " soc_validation_observations(challenge_id,run_id,kind,context_label,user_id,session_id,auth_version,http_status,proof_code,source_event_id,response_request_id,observed_at)"
                    + " VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                challenge.get("id"),
                runId,
                kind,
                label,
                user,
                session,
                version,
                status,
                proof,
                event,
                operation,
                now);
        String requestId = org.slf4j.MDC.get("traceId");
        if (requestId != null && requestId.matches("[A-Za-z0-9_-]{8,64}"))
            jdbc.update(
                    "UPDATE soc_validation_observations SET observed_request_id=? WHERE"
                        + " challenge_id=?",
                    requestId,
                    challenge.get("id"));
        changes.record("VALIDATION", runId, 0);
    }
}
