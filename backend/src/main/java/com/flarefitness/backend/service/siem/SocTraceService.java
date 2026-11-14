package com.flarefitness.backend.service.siem;

import com.flarefitness.backend.exception.*;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.nio.file.Path;
import java.util.*;

@Service
public class SocTraceService {
    public record Span(
            String service,
            String spanId,
            String parentSpanId,
            String method,
            String route,
            int status,
            long durationNanos,
            String requestId,
            String at) {}

    public record Trace(String traceId, String state, List<Span> spans, boolean hasMore) {}

    private final SiemElasticGateway elastic;
    private final boolean enabled;
    private final Path key;

    public SocTraceService(
            SiemElasticGateway elastic,
            @Value("${soc.tracing.enabled:false}") boolean enabled,
            @Value("${soc.tracing.reader-key-file:}") String key) {
        this.elastic = elastic;
        this.enabled = enabled;
        this.key = key.isBlank() ? null : Path.of(key);
    }

    public Trace read(String id) {
        if (!enabled) throw new ResourceNotFoundException("Tracing disabled.");
        if (id == null || !id.matches("[0-9a-f]{32}"))
            throw new BadRequestException("A 32-character trace ID is required.");
        if (key == null) throw new ServiceUnavailableException("Trace reader not configured.");
        var result = elastic.traceDocuments(id, key);
        var hits = result.path("hits").path("hits");
        if (!hits.isArray() || hits.size() > 101)
            throw new ServiceUnavailableException("Trace response invalid.");
        var spans = new ArrayList<Span>();
        boolean invalid = false;
        for (var hit : hits) {
            var source = hit.path("_source");
            var attrs = source.path("attributes");
            String service =
                    source.path("resource").path("attributes").path("service.name").asText();
            String span = source.path("span_id").asText(),
                    parent = source.path("parent_span_id").asText();
            String method = attrs.path("http.request.method").asText(),
                    route = attrs.path("http.route").asText();
            String request = attrs.path("http.request.id").asText();
            long duration = source.path("duration").asLong(-1);
            if (!id.equals(source.path("trace_id").asText())
                    || !Set.of("flare-gateway", "flare-backend").contains(service)
                    || !span.matches("[0-9a-f]{16}")
                    || !parent.isEmpty() && !parent.matches("[0-9a-f]{16}")
                    || !Set.of("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "OTHER")
                            .contains(method)
                    || !Set.of(
                                    "demo_decoy",
                                    "validation_probe",
                                    "auth_login",
                                    "auth_me",
                                    "api_other")
                            .contains(route)
                    || !request.matches("[A-Za-z0-9_-]{8,64}")
                    || duration < 0
                    || duration > 600000000000L) {
                invalid = true;
                continue;
            }
            if (spans.size() < 100)
                spans.add(
                        new Span(
                                service,
                                span,
                                parent,
                                method,
                                route,
                                attrs.path("http.response.status_code").asInt(),
                                duration,
                                request,
                                source.path("@timestamp").asText()));
        }
        return new Trace(
                id,
                invalid ? "PARTIAL" : hits.isEmpty() ? "NOT_RECORDED" : "AVAILABLE",
                List.copyOf(spans),
                hits.size() > 100);
    }
}
