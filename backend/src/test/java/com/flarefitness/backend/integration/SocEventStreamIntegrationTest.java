package com.flarefitness.backend.integration;

import static org.assertj.core.api.Assertions.*;

import com.flarefitness.backend.entity.User;
import com.flarefitness.backend.repository.UserRepository;
import com.flarefitness.backend.security.AuthSessionRegistry;
import com.flarefitness.backend.security.TokenFingerprint;
import com.flarefitness.backend.service.siem.SocChangeFeed;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.io.*;
import java.net.*;
import java.net.http.*;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;

@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = {
            "server.address=127.0.0.1",
            "soc.events.enabled=true",
            "soc.v2.sessions.observe-enabled=true",
            "soc.v2.sessions.enforce-enabled=true"
        })
class SocEventStreamIntegrationTest extends ContainerizedIntegrationTest {
    @LocalServerPort int port;
    @Autowired AuthSessionRegistry registry;
    @Autowired UserRepository users;
    @Autowired PasswordEncoder passwords;
    @Autowired SocChangeFeed feed;
    @Autowired JdbcTemplate jdbc;
    @Autowired PlatformTransactionManager manager;

    String token(String role) {
        var user = new User();
        user.setId(UUID.randomUUID().toString());
        user.setUsername("stream-" + UUID.randomUUID());
        user.setRole(role);
        user.setHoTen("Stream fixture");
        user.setStatus("Hoat dong");
        user.setPassword(passwords.encode("Fixture#12345"));
        user.setCreatedAt(LocalDateTime.now(ZoneOffset.UTC));
        users.saveAndFlush(user);
        return registry.issue(user.getId(), user.getPassword()).token();
    }

    HttpResponse<InputStream> open(HttpClient client, String token, String cursor)
            throws Exception {
        return client.sendAsync(
                        HttpRequest.newBuilder(
                                        URI.create(
                                                "http://127.0.0.1:" + port + "/api/siem/v2/events"))
                                .header("Authorization", "Bearer " + token)
                                .header("Last-Event-ID", cursor)
                                .GET()
                                .build(),
                        HttpResponse.BodyHandlers.ofInputStream())
                .get(5, TimeUnit.SECONDS);
    }

    String frame(BufferedReader reader) throws Exception {
        return CompletableFuture.supplyAsync(
                        () -> {
                            try {
                                StringBuilder result = new StringBuilder();
                                String line;
                                while ((line = reader.readLine()) != null) {
                                    if (line.isEmpty()) return result.toString();
                                    result.append(line).append('\n');
                                    if (result.length() > 8192) throw new IOException();
                                }
                                return result.toString();
                            } catch (IOException failure) {
                                throw new CompletionException(failure);
                            }
                        },
                        Executors.newVirtualThreadPerTaskExecutor())
                .get(20, TimeUnit.SECONDS);
    }

    @Test
    void privateStreamFlushesImmediatelyReplaysAndStopsAfterSessionRevocation() throws Exception {
        var client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2)).build();
        String token = token("SOC"), cursor = feed.watermark().cursor();
        try (var first = open(client, token, cursor).body();
                var second = open(client, token, cursor).body()) {
            var reader =
                    new BufferedReader(
                            new InputStreamReader(first, java.nio.charset.StandardCharsets.UTF_8));
            assertThat(frame(reader)).contains("connected");
            var denied = open(client, token, cursor);
            assertThat(denied.statusCode()).isEqualTo(409);
            denied.body().close();
            var customer = open(client, token("CUSTOMER"), cursor);
            assertThat(customer.statusCode()).isEqualTo(403);
            customer.body().close();
            new TransactionTemplate(manager)
                    .executeWithoutResult(tx -> feed.record("INCIDENT", "stream-fixture", 1));
            feed.dispatch();
            assertThat(frame(reader)).contains("event:change", "stream-fixture", "id:");
            var row =
                    jdbc.queryForMap(
                            "SELECT id,user_id FROM auth_sessions WHERE token_fingerprint=?",
                            TokenFingerprint.sha256(token));
            new TransactionTemplate(manager)
                    .executeWithoutResult(
                            tx -> {
                                registry.lockUser(row.get("user_id").toString());
                                registry.revokeOne(
                                        row.get("id").toString(),
                                        row.get("user_id").toString(),
                                        "Revoke stream fixture session");
                            });
            String event = frame(reader);
            if (!event.contains("auth-expired")) event = frame(reader);
            assertThat(event).contains("event:auth-expired");
        }
    }
}
