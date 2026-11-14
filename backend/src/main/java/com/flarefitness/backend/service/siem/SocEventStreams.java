package com.flarefitness.backend.service.siem;

import com.flarefitness.backend.exception.*;
import com.flarefitness.backend.repository.UserRepository;
import com.flarefitness.backend.security.*;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

import java.time.*;
import java.util.*;
import java.util.concurrent.atomic.AtomicBoolean;

/** Four bounded streams globally, two per operator. REST remains authoritative. */
@Service
public class SocEventStreams {
    private final SocChangeFeed feed;
    private final JwtTokenService jwt;
    private final RedisTokenStore tokens;
    private final UserRepository users;
    private final JdbcTemplate jdbc;
    private final Map<String, Integer> owners = new HashMap<>();
    private int total;

    public SocEventStreams(
            SocChangeFeed feed,
            JwtTokenService jwt,
            RedisTokenStore tokens,
            UserRepository users,
            JdbcTemplate jdbc) {
        this.feed = feed;
        this.jwt = jwt;
        this.tokens = tokens;
        this.users = users;
        this.jdbc = jdbc;
    }

    private synchronized void reserve(String owner) {
        if (total >= 4 || owners.getOrDefault(owner, 0) >= 2)
            throw new ConflictException("Stream limit reached.");
        total++;
        owners.merge(owner, 1, Integer::sum);
    }

    private synchronized void release(String owner) {
        total--;
        owners.computeIfPresent(owner, (key, count) -> count <= 1 ? null : count - 1);
    }

    private boolean authorized(String owner, String token) {
        try {
            if (token == null || !jwt.isValid(token) || !owner.equals(jwt.extractUserId(token)))
                return false;
            var user = users.findById(owner).orElse(null);
            if (user == null) return false;
            var principal = new CurrentUserPrincipal(user);
            if (!principal.isEnabled()
                    || !principal.isAccountNonLocked()
                    || !Set.of("ROLE_SOC", "ROLE_ADMIN")
                            .contains(CurrentUserPrincipal.toAuthority(user.getRole()))
                    || jwt.extractAuthVersion(token)
                            != (user.getAuthVersion() == null ? 0L : user.getAuthVersion()))
                return false;
            String allowed = tokens.findUsername(token);
            if (allowed == null || !allowed.equalsIgnoreCase(user.getUsername())) return false;
            var rows =
                    jdbc.query(
                            "SELECT state FROM auth_sessions WHERE token_fingerprint=? AND"
                                + " user_id=?",
                            (r, n) -> r.getString(1),
                            TokenFingerprint.sha256(token),
                            owner);
            return rows.isEmpty() || rows.size() == 1 && "ACTIVE".equals(rows.getFirst());
        } catch (RuntimeException unavailable) {
            return false;
        }
    }

    public SseEmitter open(String owner, String token, String initialCursor) {
        if (!feed.enabled()) throw new ResourceNotFoundException("Change feed disabled.");
        if (!authorized(owner, token)) throw new UnauthorizedException("Session unavailable.");
        reserve(owner);
        var emitter = new SseEmitter(0L);
        var closed = new AtomicBoolean();
        Runnable finish =
                () -> {
                    if (closed.compareAndSet(false, true)) {
                        release(owner);
                        emitter.complete();
                    }
                };
        emitter.onCompletion(finish);
        emitter.onTimeout(finish);
        emitter.onError(error -> finish.run());
        Thread.ofVirtual()
                .name("soc-invalidations")
                .start(
                        () -> {
                            String cursor = initialCursor;
                            long heartbeat = System.nanoTime(), auth = System.nanoTime();
                            try {
                                emitter.send(SseEmitter.event().comment("connected"));
                                while (!closed.get()) {
                                    if (System.nanoTime() - auth
                                            >= Duration.ofSeconds(15).toNanos()) {
                                        if (!authorized(owner, token)) {
                                            emitter.send(
                                                    SseEmitter.event()
                                                            .name("auth-expired")
                                                            .data("{}"));
                                            break;
                                        }
                                        auth = System.nanoTime();
                                    }
                                    var page = feed.after(cursor);
                                    if (page.reset()) {
                                        cursor = page.watermark().cursor();
                                        emitter.send(
                                                SseEmitter.event()
                                                        .name("reset")
                                                        .id(cursor)
                                                        .data(
                                                                Map.of(
                                                                        "reason",
                                                                        "SNAPSHOT_REQUIRED")));
                                    } else
                                        for (var change : page.changes()) {
                                            if (closed.get()) break;
                                            cursor =
                                                    page.watermark().epoch()
                                                            + ":"
                                                            + change.sequence();
                                            emitter.send(
                                                    SseEmitter.event()
                                                            .name("change")
                                                            .id(cursor)
                                                            .data(change));
                                        }
                                    if (System.nanoTime() - heartbeat
                                            >= Duration.ofSeconds(15).toNanos()) {
                                        emitter.send(SseEmitter.event().comment("keep-alive"));
                                        heartbeat = System.nanoTime();
                                    }
                                    Thread.sleep(1000);
                                }
                            } catch (Exception disconnected) {
                                /* Replay or a fresh snapshot reconciles the next connection. */
                            } finally {
                                finish.run();
                            }
                        });
        return emitter;
    }
}
