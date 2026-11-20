package com.flarefitness.backend.service.siem;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;

/** Reads a private host-authored report. Never shells out or probes cloud infrastructure. */
@Service
public class SocResourceReadiness {
    public record Readiness(
            String state,
            boolean canStart,
            boolean stopGeneration,
            String profile,
            Instant collectedAt,
            List<String> reasons) {}

    private final Path report;
    private final String profile;
    private final ObjectMapper mapper;
    private final Clock clock;
    @org.springframework.beans.factory.annotation.Autowired private SocRulePublisher monitor;

    @Value("${soc.demo.require-monitor-readiness:true}")
    private boolean requireMonitor;

    @Value("${soc.demo.monitor-resource-profile:monitor-16}")
    private String monitorProfile = "monitor-16";

    @org.springframework.beans.factory.annotation.Autowired
    public SocResourceReadiness(
            ObjectMapper mapper,
            @Value("${soc.demo.resource-report:}") String report,
            @Value("${soc.demo.resource-profile:web-8}") String profile) {
        this(mapper, report.isBlank() ? null : Path.of(report), profile, Clock.systemUTC());
    }

    SocResourceReadiness(ObjectMapper mapper, Path report, String profile, Clock clock) {
        this.mapper = mapper;
        this.report = report;
        this.profile = profile;
        this.clock = clock;
    }

    public Readiness current() {
        Readiness host = host();
        if (!requireMonitor) return host;
        try {
            if (!List.of("monitor-8", "monitor-16").contains(monitorProfile))
                return unknown("MONITOR_PROFILE_INVALID");
            Readiness remote = validate(monitor.monitorResourceReport(), monitorProfile);
            var reasons = new java.util.ArrayList<>(host.reasons());
            remote.reasons().forEach(reason -> reasons.add("MONITOR_" + reason));
            String state =
                    host.state().equals("UNKNOWN") || remote.state().equals("UNKNOWN")
                            ? "UNKNOWN"
                            : !host.canStart() || !remote.canStart()
                                    ? "BLOCKED"
                                    : host.state().equals("WARNING")
                                                    || remote.state().equals("WARNING")
                                            ? "WARNING"
                                            : "READY";
            return new Readiness(
                    state,
                    host.canStart() && remote.canStart(),
                    host.stopGeneration() || remote.stopGeneration(),
                    profile,
                    host.collectedAt(),
                    List.copyOf(reasons));
        } catch (Exception unavailable) {
            return unknown("MONITOR_REPORT_UNAVAILABLE");
        }
    }

    private Readiness host() {
        try {
            if (report == null
                    || !report.isAbsolute()
                    || !Files.isRegularFile(report, LinkOption.NOFOLLOW_LINKS)
                    || Files.size(report) > 32768) return unknown("REPORT_UNAVAILABLE");
            // Read at most the cap, including a concurrent growing replacement.
            byte[] bytes;
            try (var input = Files.newInputStream(report, LinkOption.NOFOLLOW_LINKS)) {
                bytes = input.readNBytes(32769);
            }
            if (bytes.length > 32768) return unknown("REPORT_INVALID");
            JsonNode value = mapper.readTree(bytes);
            return validate(value, profile);
        } catch (Exception unavailable) {
            return unknown("REPORT_INVALID");
        }
    }

    private Readiness validate(JsonNode value, String expectedProfile) {
        try {
            Instant at = Instant.parse(value.path("collected_at").asText());
            Duration age = Duration.between(at, clock.instant());
            if (age.isNegative() || age.compareTo(Duration.ofSeconds(15)) > 0)
                return unknown("REPORT_STALE");
            if (!expectedProfile.equals(value.path("profile").asText())
                    || !"demo".equals(value.path("phase").asText()))
                return unknown("REPORT_PROFILE_MISMATCH");
            String state = value.path("state").asText();
            if (!List.of("READY", "WARNING", "BLOCKED", "UNKNOWN").contains(state)
                    || !value.path("can_start").isBoolean()
                    || !value.path("stop_generation").isBoolean()
                    || !value.path("reasons").isArray()) return unknown("REPORT_INVALID");
            List<String> reasons = new java.util.ArrayList<>();
            for (JsonNode reason : value.path("reasons")) {
                String code = reason.asText();
                if (!reason.isTextual()
                        || !code.matches("[A-Z_]{1,64}(:[a-z]{1,16})?")
                        || reasons.size() >= 16) return unknown("REPORT_INVALID");
                reasons.add(code);
            }
            boolean canStart =
                    (state.equals("READY") || state.equals("WARNING"))
                            && reasons.isEmpty()
                            && value.path("can_start").booleanValue()
                            && !value.path("stop_generation").booleanValue();
            if ((state.equals("READY") || state.equals("WARNING")) && !canStart
                    || state.equals("BLOCKED")
                            && (value.path("can_start").booleanValue()
                                    || reasons.isEmpty()
                                    || !value.path("stop_generation").booleanValue()
                                            && !reasons.equals(List.of("MEMORY_HEADROOM_LOW")))
                    || state.equals("UNKNOWN")
                            && (value.path("can_start").booleanValue()
                                    || !value.path("stop_generation").booleanValue()))
                return unknown("REPORT_INVALID");
            return new Readiness(
                    state,
                    canStart,
                    value.path("stop_generation").booleanValue(),
                    profile,
                    at,
                    List.copyOf(reasons));
        } catch (Exception unavailable) {
            return unknown("REPORT_INVALID");
        }
    }

    private Readiness unknown(String reason) {
        return new Readiness("UNKNOWN", false, true, profile, null, List.of(reason));
    }
}
