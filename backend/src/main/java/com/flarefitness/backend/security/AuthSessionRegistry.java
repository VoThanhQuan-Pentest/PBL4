package com.flarefitness.backend.security;

import com.flarefitness.backend.entity.User;
import com.flarefitness.backend.exception.*;
import com.flarefitness.backend.repository.UserRepository;
import com.flarefitness.backend.service.siem.SecurityEventNormalizer;

import jakarta.persistence.EntityManager;

import org.slf4j.*;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.*;

import java.time.*;
import java.util.*;

@Service
public class AuthSessionRegistry {
    private static final Logger LOG = LoggerFactory.getLogger(AuthSessionRegistry.class);
    private final JdbcTemplate jdbc;
    private final UserRepository users;
    private final JwtTokenService jwt;
    private final RedisTokenStore tokens;
    private final EntityManager em;
    private final boolean observe, enforce;

    public AuthSessionRegistry(
            JdbcTemplate jdbc,
            UserRepository users,
            JwtTokenService jwt,
            RedisTokenStore tokens,
            EntityManager em,
            @Value("${soc.v2.sessions.observe-enabled:false}") boolean observe,
            @Value("${soc.v2.sessions.enforce-enabled:false}") boolean enforce) {
        if (enforce && !observe)
            throw new IllegalStateException("Session enforcement requires observation.");
        this.jdbc = jdbc;
        this.users = users;
        this.jwt = jwt;
        this.tokens = tokens;
        this.em = em;
        this.observe = observe;
        this.enforce = enforce;
    }

    @Transactional
    public User lockUser(String id) {
        var user =
                users.findActiveByIdForUpdate(id)
                        .orElseThrow(() -> new UnauthorizedException("Account unavailable."));
        em.refresh(user);
        return user;
    }

    public boolean available() {
        return observe && enforce;
    }

    /** Internal only: caller must supply the token already accepted by the JWT filter. */
    @Transactional(readOnly = true)
    public String acceptedSessionId(String token, String userId) {
        if (!available() || token == null || userId == null) return null;
        var ids = jdbc.query("SELECT id FROM auth_sessions WHERE token_fingerprint=? AND user_id=?",
                (row, index) -> row.getString(1), TokenFingerprint.sha256(token), userId);
        return ids.size() == 1 ? ids.getFirst() : null;
    }

    public record Issued(String token, User user) {}

    @Transactional
    public Issued issue(String userId, String verifiedPasswordHash) {
        return issue(userId, verifiedPasswordHash, ignored -> {});
    }

    @Transactional
    public Issued issue(
            String userId,
            String verifiedPasswordHash,
            java.util.function.Consumer<User> lockedUpdate) {
        var user =
                users.findActiveByIdForUpdate(userId)
                        .orElseThrow(() -> new UnauthorizedException("Account unavailable."));
        em.refresh(user);
        var principal = new CurrentUserPrincipal(user);
        if (!Objects.equals(user.getPassword(), verifiedPasswordHash)
                || !principal.isEnabled()
                || !principal.isAccountNonLocked())
            throw new UnauthorizedException("Account unavailable.");
        lockedUpdate.accept(user);
        String token = jwt.generateToken(principal);
        tokens.save(token, user.getUsername(), jwt.getExpirationSeconds());
        if (observe) remember(token, userId, null, null);
        return new Issued(token, user);
    }

    @Transactional
    public boolean accepted(String token, String userId, String ip, String agent) {
        String fingerprint = TokenFingerprint.sha256(token);
        var state =
                jdbc.query(
                        "SELECT state FROM auth_sessions WHERE token_fingerprint=? AND user_id=?",
                        (r, n) -> r.getString(1),
                        fingerprint,
                        userId);
        // Rollout flags never resurrect durable revocations from an earlier enabled release.
        if (!state.isEmpty() && !"ACTIVE".equals(state.getFirst())) return false;
        if (!observe) return true;
        if (state.isEmpty()) remember(token, userId, ip, agent);
        jdbc.update(
                "UPDATE auth_sessions SET"
                    + " last_seen_at=?,last_ip=?,first_ip=COALESCE(first_ip,?),browser_family=COALESCE(browser_family,?)"
                    + " WHERE token_fingerprint=? AND user_id=? AND state='ACTIVE' AND (last_ip IS"
                    + " NULL OR last_seen_at<?)",
                LocalDateTime.now(ZoneOffset.UTC),
                ip,
                ip,
                SecurityEventNormalizer.userAgentFamily(agent),
                fingerprint,
                userId,
                LocalDateTime.now(ZoneOffset.UTC).minusMinutes(1));
        return true;
    }

    private void remember(String token, String userId, String ip, String agent) {
        var pseudo =
                jwt.extractSessionTelemetry(token, userId)
                        .map(s -> s.sessionPseudonym())
                        .orElse(null);
        jdbc.update(
                "INSERT IGNORE INTO"
                    + " auth_sessions(id,user_id,token_fingerprint,session_pseudonym,auth_version,issued_at,expires_at,last_seen_at,first_ip,last_ip,browser_family,state)"
                    + " VALUES (?,?,?,?,?,?,?,?,?,?,?,'ACTIVE')",
                "session-" + UUID.randomUUID(),
                userId,
                TokenFingerprint.sha256(token),
                pseudo,
                jwt.extractAuthVersion(token),
                LocalDateTime.ofInstant(jwt.verifiedIssuedAt(token), ZoneOffset.UTC),
                LocalDateTime.ofInstant(jwt.verifiedExpiresAt(token), ZoneOffset.UTC),
                LocalDateTime.now(ZoneOffset.UTC),
                ip,
                ip,
                SecurityEventNormalizer.userAgentFamily(agent));
    }

    /** Call while holding the user lock, after increasing auth_version. */
    public void revokePrevious(User user, String reason) {
        revokePrevious(user, reason, user.getUsername());
    }

    public void revokePrevious(User user, String reason, String cleanupUsername) {
        jdbc.update(
                "UPDATE auth_sessions SET state='REVOKED',revoked_at=?,reason=? WHERE user_id=? AND"
                    + " auth_version<? AND state='ACTIVE'",
                LocalDateTime.now(ZoneOffset.UTC),
                reason,
                user.getId(),
                user.getAuthVersion());
        Set<String> captured;
        try {
            captured = tokens.capture(cleanupUsername);
        } catch (RuntimeException unavailable) {
            captured = Set.of();
            LOG.warn("Session cleanup deferred; DB auth version remains authoritative.");
        }
        final var old = captured;
        TransactionSynchronizationManager.registerSynchronization(
                new TransactionSynchronization() {
                    @Override
                    public void afterCommit() {
                        try {
                            tokens.revokeCaptured(cleanupUsername, old);
                        } catch (RuntimeException unavailable) {
                            LOG.warn(
                                    "Captured session cleanup failed; DB revocation remains"
                                        + " authoritative.");
                        }
                    }
                });
    }

    @Transactional
    public void logoutAll(String username) {
        var user =
                users.findByUsernameIgnoreCaseForUpdate(username)
                        .orElseThrow(() -> new UnauthorizedException("Account unavailable."));
        em.refresh(user);
        user.setAuthVersion((user.getAuthVersion() == null ? 0 : user.getAuthVersion()) + 1);
        users.saveAndFlush(user);
        revokePrevious(user, "LOGOUT_ALL");
    }

    @Transactional
    public void logout(String token) {
        jdbc.update(
                "UPDATE auth_sessions SET state='REVOKED',revoked_at=?,reason='LOGOUT' WHERE"
                    + " token_fingerprint=? AND state='ACTIVE'",
                LocalDateTime.now(ZoneOffset.UTC),
                TokenFingerprint.sha256(token));
        try {
            tokens.revoke(token);
        } catch (RuntimeException unavailable) {
            LOG.warn("Logout cleanup deferred.");
        }
    }

    @Transactional
    public void revokeOne(String sessionId, String userId, String reason) {
        if (!available()) throw new ConflictException("Single-session response is not enabled.");
        var user =
                users.findActiveByIdForUpdate(userId)
                        .orElseThrow(() -> new ResourceNotFoundException("Customer not found."));
        var rows =
                jdbc.queryForList(
                        "SELECT token_fingerprint,state,expires_at FROM auth_sessions WHERE id=?"
                            + " AND user_id=? FOR UPDATE",
                        sessionId,
                        userId);
        if (rows.isEmpty())
            throw new org.springframework.security.access.AccessDeniedException(
                    "Session does not belong to the response account.");
        var row = rows.getFirst();
        var expires =
                jdbc.queryForObject(
                        "SELECT expires_at FROM auth_sessions WHERE id=?",
                        (r, n) -> r.getObject(1, LocalDateTime.class),
                        sessionId);
        if (!"ACTIVE".equals(row.get("state"))
                || !expires.isAfter(LocalDateTime.now(ZoneOffset.UTC)))
            throw new ConflictException("Session is no longer active.");
        jdbc.update(
                "UPDATE auth_sessions SET state='REVOKED',revoked_at=?,reason=? WHERE id=?",
                LocalDateTime.now(ZoneOffset.UTC),
                reason,
                sessionId);
        String fingerprint = row.get("token_fingerprint").toString();
        TransactionSynchronizationManager.registerSynchronization(
                new TransactionSynchronization() {
                    @Override
                    public void afterCommit() {
                        try {
                            tokens.revokeCaptured(user.getUsername(), Set.of(fingerprint));
                        } catch (RuntimeException unavailable) {
                            LOG.warn("Single-session cleanup deferred; DB revocation enforced.");
                        }
                    }
                });
    }

    /**
     * Expired tokens cannot authenticate. Retain response-linked rows and bounded metadata for 30
     * days beyond expiry.
     */
    @org.springframework.scheduling.annotation.Scheduled(fixedDelay = 3600000)
    @Transactional
    public void purgeExpiredMetadata() {
        if (!observe) return;
        var cutoff = LocalDateTime.now(ZoneOffset.UTC).minusDays(30);
        var ids =
                jdbc.query(
                        "SELECT s.id FROM auth_sessions s WHERE s.expires_at<? AND NOT EXISTS"
                            + " (SELECT 1 FROM siem_single_session_revocations r WHERE"
                            + " r.session_id=s.id) ORDER BY s.expires_at,s.id LIMIT 500",
                        (r, n) -> r.getString(1),
                        cutoff);
        for (String id : ids)
            jdbc.update(
                    "DELETE FROM auth_sessions WHERE id=? AND expires_at<? AND NOT EXISTS (SELECT 1"
                        + " FROM siem_single_session_revocations r WHERE r.session_id=?)",
                    id,
                    cutoff,
                    id);
    }

    public record Session(
            String id,
            String userId,
            LocalDateTime issuedAt,
            LocalDateTime expiresAt,
            LocalDateTime lastSeenAt,
            String firstIp,
            String lastIp,
            String browserFamily,
            String state) {}

    public List<Session> list(String userId, int page, int size) {
        return list(userId,page,size,null);
    }
    public List<Session> list(String userId, int page, int size,String preferredSession) {
        if (page < 0 || page > 10000 || size < 1 || size > 100)
            throw new BadRequestException("Invalid session page.");
        return jdbc.query(
                "SELECT"
                    + " id,user_id,issued_at,expires_at,last_seen_at,first_ip,last_ip,browser_family,CASE"
                    + " WHEN state='ACTIVE' AND expires_at<=UTC_TIMESTAMP(6) THEN 'EXPIRED' ELSE"
                    + " state END AS effective_state FROM auth_sessions WHERE user_id=? ORDER BY"
                    + " CASE WHEN id=? THEN 0 ELSE 1 END,issued_at DESC,id LIMIT ? OFFSET ?",
                (r, n) ->
                        new Session(
                                r.getString(1),
                                r.getString(2),
                                r.getObject(3, LocalDateTime.class),
                                r.getObject(4, LocalDateTime.class),
                                r.getObject(5, LocalDateTime.class),
                                r.getString(6),
                                r.getString(7),
                                r.getString(8),
                                r.getString(9)),
                userId,
                preferredSession,
                size,
                page * size);
    }
}
