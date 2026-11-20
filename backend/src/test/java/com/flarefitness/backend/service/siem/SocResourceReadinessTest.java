package com.flarefitness.backend.service.siem;

import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.databind.ObjectMapper;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;

class SocResourceReadinessTest {
    @TempDir Path directory;
    private final Instant now = Instant.parse("2026-11-14T12:00:00Z");

    private SocResourceReadiness service(Path report) {
        return new SocResourceReadiness(
                new ObjectMapper(), report, "web-8", Clock.fixed(now, ZoneOffset.UTC));
    }

    private Path report(String state, boolean start, boolean stop, Instant at) throws Exception {
        Path file = directory.resolve("report.json");
        Files.writeString(
                file,
                "{\"state\":\""
                        + state
                        + "\",\"can_start\":"
                        + start
                        + ",\"stop_generation\":"
                        + stop
                        + ",\"profile\":\"web-8\",\"phase\":\"demo\","
                        + "\"reasons\":[],\"collected_at\":\""
                        + at
                        + "\"}");
        return file;
    }

    @Test
    void currentFreshReadyReportAllowsNewWork() throws Exception {
        assertTrue(
                service(report("WARNING", true, false, now.minusSeconds(5))).current().canStart());
    }

    @Test
    void absentStaleFutureCorruptAndSymlinkReportsBlock() throws Exception {
        assertFalse(service(directory.resolve("missing")).current().canStart());
        assertFalse(
                service(report("READY", true, false, now.minusSeconds(16))).current().canStart());
        assertFalse(service(report("READY", true, false, now.plusSeconds(1))).current().canStart());
        Path file = report("READY", true, false, now);
        Path link = directory.resolve("link");
        Files.createSymbolicLink(link, file);
        assertFalse(service(link).current().canStart());
        Files.writeString(file, "{}");
        assertFalse(service(file).current().canStart());
    }

    @Test
    void contradictoryOrBlockedReportsNeverAllowNewWork() throws Exception {
        assertFalse(service(report("BLOCKED", true, false, now)).current().canStart());
        assertFalse(service(report("READY", true, true, now)).current().canStart());
    }

    @Test
    void monitorMustAlsoBeFreshAndUseTheExpectedProfile() throws Exception {
        var mapper = new ObjectMapper();
        var file = report("READY", true, false, now);
        var service = service(file);
        var monitor = org.mockito.Mockito.mock(SocRulePublisher.class);
        org.springframework.test.util.ReflectionTestUtils.setField(service, "requireMonitor", true);
        org.springframework.test.util.ReflectionTestUtils.setField(service, "monitor", monitor);
        var remote =
                (com.fasterxml.jackson.databind.node.ObjectNode)
                        mapper.readTree(Files.readString(file));
        remote.put("profile", "monitor-16");
        org.mockito.Mockito.when(monitor.monitorResourceReport()).thenReturn(remote);
        assertTrue(service.current().canStart());
        remote.put("collected_at", now.minusSeconds(16).toString());
        assertFalse(service.current().canStart());
        assertTrue(service.current().stopGeneration());
        remote.put("collected_at", now.toString());
        remote.put("profile", "web-8");
        assertFalse(service.current().canStart());
        remote.put("profile", "monitor-8");
        assertFalse(service.current().canStart());
        org.springframework.test.util.ReflectionTestUtils.setField(service, "monitorProfile", "monitor-8");
        assertTrue(service.current().canStart());
        remote.put("profile", "monitor-16");
        assertFalse(service.current().canStart());
    }
}
