package com.flarefitness.backend.service.siem;

import static org.assertj.core.api.Assertions.*;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.flarefitness.backend.exception.ServiceUnavailableException;
import com.sun.net.httpserver.HttpServer;

import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.TempDir;

import java.net.InetSocketAddress;
import java.nio.file.*;
import java.time.LocalDateTime;
import java.util.concurrent.atomic.*;

class SocRulePublisherTest {
    @TempDir Path temporary;
    final ObjectMapper json = new ObjectMapper();
    HttpServer server;

    @AfterEach
    void close() {
        if (server != null) server.stop(0);
    }

    SocRulePublisher publisher(boolean enabled) throws Exception {
        var key = temporary.resolve("publisher.key");
        Files.writeString(key, "synthetic-api-key-for-wire-test");
        return new SocRulePublisher(
                json,
                "http://127.0.0.1:" + server.getAddress().getPort(),
                "flare-lab",
                key.toString(),
                enabled,
                "",
                "",
                "");
    }

    @Test
    void usesFixedSpaceAndHeadersWithoutLeakingLoggedRequestsOrFollowingRedirects()
            throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        var method = new AtomicReference<String>();
        var path = new AtomicReference<String>();
        var body = new AtomicReference<String>();
        var hits = new AtomicInteger();
        server.createContext(
                "/",
                x -> {
                    hits.incrementAndGet();
                    method.set(x.getRequestMethod());
                    path.set(x.getRequestURI().toString());
                    body.set(
                            new String(
                                    x.getRequestBody().readAllBytes(),
                                    java.nio.charset.StandardCharsets.UTF_8));
                    assertThat(x.getRequestHeaders().getFirst("Authorization"))
                            .isEqualTo("ApiKey synthetic-api-key-for-wire-test");
                    assertThat(x.getRequestHeaders().getFirst("kbn-xsrf"))
                            .isEqualTo("soc-desktop-v2");
                    byte[] data = "{\"rule_id\":\"owned\"}".getBytes();
                    x.sendResponseHeaders(200, data.length);
                    try (var out = x.getResponseBody()) {
                        out.write(data);
                    }
                });
        server.start();
        var publisher = publisher(true);
        assertThat(publisher.read("owned").path("rule_id").asText()).isEqualTo("owned");
        assertThat(path.get()).isEqualTo("/s/flare-lab/api/detection_engine/rules?rule_id=owned");
        publisher.preview(
                json.readTree("{\"type\":\"query\"}"), 120, LocalDateTime.of(2026, 11, 14, 0, 0));
        assertThat(method.get()).isEqualTo("POST");
        assertThat(path.get()).endsWith("/preview?enable_logged_requests=false");
        assertThat(json.readTree(body.get()).path("invocationCount").asInt()).isEqualTo(60);
        assertThat(json.readTree(body.get()).path("timeframeEnd").asText())
                .isEqualTo("2026-11-14T00:00Z");
        publisher.update(json.readTree("{\"rule_id\":\"owned\"}"));
        assertThat(method.get()).isEqualTo("PUT");
        assertThat(hits.get()).isEqualTo(3);
        server.removeContext("/");
        server.createContext(
                "/",
                x -> {
                    hits.incrementAndGet();
                    x.getResponseHeaders().add("Location", "http://127.0.0.1:1/credential-sink");
                    x.sendResponseHeaders(302, -1);
                    x.close();
                });
        assertThatThrownBy(() -> publisher.read("owned"))
                .isInstanceOf(ServiceUnavailableException.class)
                .hasMessage("Rule publisher HTTP 302");
        assertThat(hits.get()).isEqualTo(4);
    }

    @Test
    void rejectsOversizedResponsesDisabledPublishingAndUnsafeOrigin() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext(
                "/",
                x -> {
                    var data = new byte[1024 * 1024 + 1];
                    x.sendResponseHeaders(200, data.length);
                    try (var out = x.getResponseBody()) {
                        out.write(data);
                    }
                });
        server.start();
        assertThatThrownBy(() -> publisher(true).read("owned"))
                .hasMessage("Publisher response exceeds limit.");
        assertThatThrownBy(() -> publisher(false).read("owned"))
                .hasMessage("Rule publisher is disabled.");
        assertThatThrownBy(
                        () ->
                                new SocRulePublisher(
                                        json,
                                        "http://monitor:5601",
                                        "flare-lab",
                                        "unused",
                                        true,
                                        "",
                                        "",
                                        ""))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
