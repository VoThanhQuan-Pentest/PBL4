package com.flarefitness.backend.config;

import com.flarefitness.backend.security.IpAddressResolver;

import io.opentelemetry.api.OpenTelemetry;
import io.opentelemetry.api.common.*;
import io.opentelemetry.api.trace.*;
import io.opentelemetry.api.trace.propagation.W3CTraceContextPropagator;
import io.opentelemetry.context.Context;
import io.opentelemetry.context.propagation.TextMapGetter;
import io.opentelemetry.exporter.otlp.http.trace.OtlpHttpSpanExporter;
import io.opentelemetry.sdk.OpenTelemetrySdk;
import io.opentelemetry.sdk.resources.Resource;
import io.opentelemetry.sdk.trace.*;
import io.opentelemetry.sdk.trace.export.BatchSpanProcessor;
import io.opentelemetry.sdk.trace.samplers.*;

import jakarta.annotation.PreDestroy;
import jakarta.servlet.*;
import jakarta.servlet.http.*;

import org.slf4j.MDC;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.time.Duration;
import java.util.*;

/** Manual, allowlisted spans only. Never captures URLs, headers, bodies, SQL, users or cookies. */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 1)
public class SocTracingFilter extends OncePerRequestFilter {
    public static final String TRACE = SocTracingFilter.class.getName() + ".trace";
    public static final String SPAN = SocTracingFilter.class.getName() + ".span";
    private final boolean enabled;
    private final Tracer tracer;
    private final SdkTracerProvider provider;
    private final IpAddressResolver trustedPeers;
    private final boolean demo;
    private long window = -1;
    private int demoCount;
    private final com.flarefitness.backend.service.siem.SocResourceReadiness resources;
    private volatile boolean samplingAllowed;

    public SocTracingFilter(
            @Value("${soc.tracing.enabled:false}") boolean enabled,
            @Value("${soc.tracing.demo-sample-enabled:false}") boolean demo,
            @Value("${soc.tracing.trusted-peer-cidrs:}") String peers,
            com.flarefitness.backend.service.siem.SocResourceReadiness resources) {
        this.resources = resources;
        this.enabled = enabled;
        this.demo = demo;
        trustedPeers = new IpAddressResolver(peers);
        if (!enabled) {
            provider = null;
            tracer = OpenTelemetry.noop().getTracer("flare-manual");
            return;
        }
        var base = Sampler.parentBased(Sampler.traceIdRatioBased(0.01));
        Sampler sampler =
                new Sampler() {
                    public SamplingResult shouldSample(
                            Context parent,
                            String traceId,
                            String name,
                            SpanKind kind,
                            Attributes attributes,
                            List<io.opentelemetry.sdk.trace.data.LinkData> links) {
                        if (!samplingAllowed) return SamplingResult.drop();
                        String route = attributes.get(AttributeKey.stringKey("http.route"));
                        return demo
                                        && route != null
                                        && Set.of("demo_decoy", "validation_probe").contains(route)
                                        && demoBudget()
                                ? SamplingResult.recordAndSample()
                                : base.shouldSample(parent, traceId, name, kind, attributes, links);
                    }

                    public String getDescription() {
                        return "FlareBoundedDemoAndOnePercent";
                    }
                };
        var exporter =
                OtlpHttpSpanExporter.builder()
                        .setEndpoint("http://otel-collector:4318/v1/traces")
                        .setTimeout(Duration.ofSeconds(2))
                        .build();
        provider =
                SdkTracerProvider.builder()
                        .setSampler(sampler)
                        .setResource(
                                Resource.create(
                                        Attributes.of(
                                                AttributeKey.stringKey("service.name"),
                                                "flare-backend")))
                        .addSpanProcessor(
                                BatchSpanProcessor.builder(exporter)
                                        .setMaxQueueSize(512)
                                        .setMaxExportBatchSize(64)
                                        .setScheduleDelay(Duration.ofSeconds(1))
                                        .setExporterTimeout(Duration.ofSeconds(2))
                                        .build())
                        .build();
        tracer =
                OpenTelemetrySdk.builder()
                        .setTracerProvider(provider)
                        .build()
                        .getTracer("flare-manual", "1");
    }

    private synchronized boolean demoBudget() {
        long second = System.currentTimeMillis() / 1000;
        if (window != second) {
            window = second;
            demoCount = 0;
        }
        return demoCount++ < 2;
    }

    @org.springframework.scheduling.annotation.Scheduled(fixedDelay = 5000)
    public void updateReadiness() {
        if (enabled) samplingAllowed = resources.current().canStart();
    }

    static String route(String path) {
        return switch (path) {
            case "/api/demo/decoy-admin-backup" -> "demo_decoy";
            case "/api/demo/validation-probe" -> "validation_probe";
            case "/api/auth/login" -> "auth_login";
            case "/api/auth/me" -> "auth_me";
            default -> "api_other";
        };
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return !enabled
                || !request.getRequestURI().startsWith("/api/")
                || request.getRequestURI().equals("/api/siem/v2/events");
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws IOException, ServletException {
        Context parent = Context.root();
        if (trustedPeers.trustsTransportPeer(request.getRemoteAddr()))
            parent =
                    W3CTraceContextPropagator.getInstance()
                            .extract(
                                    parent,
                                    request,
                                    new TextMapGetter<HttpServletRequest>() {
                                        public Iterable<String> keys(HttpServletRequest ignored) {
                                            return List.of("traceparent");
                                        }

                                        public String get(HttpServletRequest carrier, String key) {
                                            return "traceparent".equals(key)
                                                    ? carrier.getHeader(key)
                                                    : null;
                                        }
                                    });
        String method =
                Set.of("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
                                .contains(request.getMethod())
                        ? request.getMethod()
                        : "OTHER";
        Span span =
                tracer.spanBuilder(method + " " + route(request.getRequestURI()))
                        .setParent(parent)
                        .setSpanKind(SpanKind.SERVER)
                        .setAttribute("http.route", route(request.getRequestURI()))
                        .setAttribute("http.request.method", method)
                        .startSpan();
        String requestId = MDC.get("traceId");
        if (requestId != null && requestId.matches("[A-Za-z0-9_-]{8,64}"))
            span.setAttribute("http.request.id", requestId);
        request.setAttribute(TRACE, span.getSpanContext().getTraceId());
        request.setAttribute(SPAN, span.getSpanContext().getSpanId());
        boolean failed = false;
        try (var scope = span.makeCurrent()) {
            chain.doFilter(request, response);
        } catch (IOException | ServletException | RuntimeException failure) {
            failed = true;
            span.setStatus(StatusCode.ERROR);
            throw failure;
        } finally {
            int status = failed ? 500 : response.getStatus();
            span.setAttribute("http.response.status_code", status);
            if (status >= 500) span.setStatus(StatusCode.ERROR);
            span.end();
        }
    }

    @PreDestroy
    public void close() {
        if (provider != null) provider.close();
    }
}
