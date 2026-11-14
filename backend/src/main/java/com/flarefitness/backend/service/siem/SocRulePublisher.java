package com.flarefitness.backend.service.siem;

import com.fasterxml.jackson.databind.*;
import com.flarefitness.backend.exception.ServiceUnavailableException;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.net.*;
import java.net.http.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.time.Duration;

/** Separate, least-privilege server credential. Redirects and caller-chosen URLs are forbidden. */
@Component
public class SocRulePublisher {
    private final URI base;
    private final String prefix;
    private final Path keyFile;
    private final boolean enabled;
    private final ObjectMapper json;
    private final HttpClient client;
    private final boolean monitorReadEnabled;

    public SocRulePublisher(ObjectMapper json,String origin,String space,String keyFile,boolean enabled,
            String caFile,String storeFile,String passwordFile) {
        this(json,origin,space,keyFile,enabled,caFile,storeFile,passwordFile,false);
    }

    @org.springframework.beans.factory.annotation.Autowired
    public SocRulePublisher(
            ObjectMapper json,
            @Value("${soc.v2.rules.kibana-origin:http://kibana:5601}") String origin,
            @Value("${soc.v2.rules.space:default}") String space,
            @Value("${soc.v2.rules.api-key-file:/run/flare-secrets/soc-rule-publisher.key}")
                    String keyFile,
            @Value("${soc.v2.rules.publish-enabled:false}") boolean enabled,
            @Value("${soc.v2.rules.tls-ca-file:}") String caFile,
            @Value("${soc.v2.rules.client-keystore-file:}") String storeFile,
            @Value("${soc.v2.rules.client-password-file:}") String passwordFile,
            @Value("${soc.demo.monitor-read-enabled:false}") boolean monitorReadEnabled) {
        this.json = json;
        this.monitorReadEnabled=monitorReadEnabled;
        this.base = URI.create(origin);
        this.enabled = enabled;
        this.keyFile = Path.of(keyFile);
        if (base.getHost() == null
                || base.getUserInfo() != null
                || base.getQuery() != null
                || base.getFragment() != null
                || !(base.getScheme().equals("https") || base.getScheme().equals("http"))
                || !(base.getPath().isEmpty() || base.getPath().equals("/"))
                || !space.matches("[A-Za-z0-9_-]{1,64}"))
            throw new IllegalArgumentException("Invalid rule publisher origin or space.");
        if (enabled
                && base.getScheme().equals("http")
                && !java.util.Set.of("localhost", "127.0.0.1", "[::1]").contains(base.getHost()))
            throw new IllegalArgumentException("Non-loopback rule publishing requires HTTPS.");
        var builder =
                HttpClient.newBuilder()
                        .connectTimeout(Duration.ofSeconds(3))
                        .followRedirects(HttpClient.Redirect.NEVER);
        if ((enabled || monitorReadEnabled) && !caFile.isBlank()) builder.sslContext(tls(caFile, storeFile, passwordFile));
        this.client = builder.build();
        prefix = "/s/" + space + "/api/detection_engine/rules";
    }

    private javax.net.ssl.SSLContext tls(String caFile, String storeFile, String passwordFile) {
        try {
            var trust = java.security.KeyStore.getInstance(java.security.KeyStore.getDefaultType());
            trust.load(null, null);
            try (var input = Files.newInputStream(Path.of(caFile))) {
                int i = 0;
                for (var cert :
                        java.security.cert.CertificateFactory.getInstance("X.509")
                                .generateCertificates(input))
                    trust.setCertificateEntry("ca-" + (i++), cert);
            }
            var tm =
                    javax.net.ssl.TrustManagerFactory.getInstance(
                            javax.net.ssl.TrustManagerFactory.getDefaultAlgorithm());
            tm.init(trust);
            javax.net.ssl.KeyManager[] keys = null;
            if (!storeFile.isBlank()) {
                if (passwordFile.isBlank()
                        || Files.size(Path.of(storeFile)) > 1024 * 1024
                        || Files.size(Path.of(passwordFile)) > 1024)
                    throw new IllegalArgumentException();
                char[] pass = Files.readString(Path.of(passwordFile)).trim().toCharArray();
                try {
                    var store = java.security.KeyStore.getInstance("PKCS12");
                    try (var input = Files.newInputStream(Path.of(storeFile))) {
                        store.load(input, pass);
                    }
                    var km =
                            javax.net.ssl.KeyManagerFactory.getInstance(
                                    javax.net.ssl.KeyManagerFactory.getDefaultAlgorithm());
                    km.init(store, pass);
                    keys = km.getKeyManagers();
                } finally {
                    java.util.Arrays.fill(pass, '\0');
                }
            }
            var context = javax.net.ssl.SSLContext.getInstance("TLS");
            context.init(keys, tm.getTrustManagers(), null);
            return context;
        } catch (Exception e) {
            throw new IllegalStateException("Invalid private rule publisher TLS configuration.");
        }
    }

    public boolean enabled() {
        return enabled;
    }

    public JsonNode monitorResourceReport() {
        if(!monitorReadEnabled || !base.getScheme().equals("https"))
            throw new ServiceUnavailableException("Private Monitor readiness reader is disabled.");
        try {
            var request=HttpRequest.newBuilder(base.resolve("/internal/resource-readiness"))
                    .timeout(Duration.ofSeconds(2)).header("Accept","application/json").GET().build();
            var response=client.send(request,HttpResponse.BodyHandlers.ofInputStream());
            try(var input=response.body()) {
                if(response.statusCode()!=200)throw new java.io.IOException();
                byte[] bytes=input.readNBytes(32769);if(bytes.length>32768)throw new java.io.IOException();
                return json.readTree(bytes);
            }
        }catch(Exception unavailable){throw new ServiceUnavailableException("Monitor readiness unavailable.");}
    }

    public JsonNode read(String ruleId) {
        return call(
                "GET",
                prefix + "?rule_id=" + URLEncoder.encode(ruleId, StandardCharsets.UTF_8),
                null,
                12);
    }

    public JsonNode preview(JsonNode definition, int minutes, java.time.LocalDateTime end) {
        return preview(definition, minutes, end, Duration.ofSeconds(60));
    }

    public JsonNode preview(
            JsonNode definition, int minutes, java.time.LocalDateTime end, Duration budget) {
        var body = definition.deepCopy();
        ((com.fasterxml.jackson.databind.node.ObjectNode) body)
                .put("invocationCount", Math.max(1, Math.min(60, minutes)));
        ((com.fasterxml.jackson.databind.node.ObjectNode) body)
                .put("timeframeEnd", end.atOffset(java.time.ZoneOffset.UTC).toString());
        return call(
                "POST",
                prefix + "/preview?enable_logged_requests=false",
                body,
                budget.compareTo(Duration.ofSeconds(60)) > 0 ? Duration.ofSeconds(60) : budget);
    }

    public void update(JsonNode definition) {
        call("PUT", prefix, definition, 20);
    }

    private JsonNode call(String method, String path, JsonNode body, int seconds) {
        return call(method, path, body, Duration.ofSeconds(seconds));
    }

    private JsonNode call(String method, String path, JsonNode body, Duration timeout) {
        if (!enabled) throw new ServiceUnavailableException("Rule publisher is disabled.");
        try {
            if (Files.size(keyFile) > 4096)
                throw new IllegalStateException("Publisher key exceeds limit.");
            String key = Files.readString(keyFile, StandardCharsets.UTF_8).trim();
            if (key.length() < 16
                    || key.length() > 4096
                    || key.chars().anyMatch(Character::isWhitespace))
                throw new IllegalStateException("Invalid publisher key.");
            var request =
                    HttpRequest.newBuilder(base.resolve(path))
                            .timeout(timeout)
                            .header("Authorization", "ApiKey " + key)
                            .header("kbn-xsrf", "soc-desktop-v2")
                            .header("Elastic-Api-Version", "2023-10-31")
                            .header("Content-Type", "application/json")
                            .method(
                                    method,
                                    body == null
                                            ? HttpRequest.BodyPublishers.noBody()
                                            : HttpRequest.BodyPublishers.ofString(
                                                    json.writeValueAsString(body)))
                            .build();
            var response = client.send(request, HttpResponse.BodyHandlers.ofInputStream());
            byte[] bytes;
            try (var input = response.body()) {
                bytes = input.readNBytes(1024 * 1024 + 1);
            }
            if (bytes.length > 1024 * 1024)
                throw new ServiceUnavailableException("Publisher response exceeds limit.");
            if (response.statusCode() < 200 || response.statusCode() >= 300)
                throw new ServiceUnavailableException(
                        "Rule publisher HTTP " + response.statusCode());
            return json.readTree(bytes);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new ServiceUnavailableException("Rule publisher interrupted.");
        } catch (ServiceUnavailableException e) {
            throw e;
        } catch (Exception e) {
            throw new ServiceUnavailableException("Rule publisher unavailable.");
        }
    }
}
