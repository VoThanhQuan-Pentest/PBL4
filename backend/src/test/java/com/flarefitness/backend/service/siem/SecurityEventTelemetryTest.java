package com.flarefitness.backend.service.siem;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.flarefitness.backend.entity.siem.SiemSecurityEvent;
import com.flarefitness.backend.repository.siem.SiemSecurityEventRepository;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.LocalDateTime;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.ArgumentCaptor;

class SecurityEventTelemetryTest {
    @TempDir Path temp;

    @Test
    void exportsOnlyServerObservedRequestFieldsAndVerifiedSessionMetadata() throws Exception {
        var repository = mock(SiemSecurityEventRepository.class);
        var service = new SecurityEventService(repository, true);
        var session = SecuritySessionContext.fromVerifiedClaims("customer-1",
                "4e86ad52-994e-4e6e-a39d-6bc9df3f8537", Instant.now().minusSeconds(60)).orElseThrow();
        service.recordCustomerRequest("customer-1", "127.0.0.1", "GET", "/api/products/private-product-id",
                404, "Firefox/128 agent-secret", session);
        ArgumentCaptor<SiemSecurityEvent> capture = ArgumentCaptor.forClass(SiemSecurityEvent.class);
        verify(repository).save(capture.capture());
        var event = capture.getValue();
        when(repository.findByExportedAtIsNullOrderByCreatedAtAsc(any())).thenReturn(List.of(event));
        Path output = temp.resolve("events.ndjson");
        var json = new ObjectMapper();
        new SecurityEventExportWorker(repository, json, true, output.toString(), 100_000).exportPending();
        String line = Files.readString(output);
        var document = json.readTree(line);
        assertThat(document.at("/session/pseudonym").asText()).isEqualTo(session.sessionPseudonym());
        assertThat(document.at("/session/issued_at").asText()).endsWith("Z");
        assertThat(document.path("telemetry").isMissingNode()).isTrue();
        assertThat(line).doesNotContain("private-product-id", "agent-secret", "jti", "token", "{id}");
    }

    @Test
    void legacyEventsAndInvalidStoredSessionMetadataDoNotExportPseudonyms() throws Exception {
        var legacy = new SiemSecurityEvent();
        legacy.setId("legacy"); legacy.setEventTimestamp(LocalDateTime.of(2026, 1, 1, 0, 0));
        legacy.setCreatedAt(legacy.getEventTimestamp()); legacy.setEventType("AUTH");
        legacy.setAction("LOGIN"); legacy.setOutcome("SUCCESS"); legacy.setActorUserId("customer-1");
        legacy.setSessionPseudonym("raw-jti-secret"); legacy.setSessionIssuedAt(legacy.getEventTimestamp());
        var repository = mock(SiemSecurityEventRepository.class);
        when(repository.findByExportedAtIsNullOrderByCreatedAtAsc(any())).thenReturn(List.of(legacy));
        Path output = temp.resolve("legacy.ndjson");
        new SecurityEventExportWorker(repository, new ObjectMapper(), true, output.toString(), 100_000).exportPending();
        String line = Files.readString(output);
        assertThat(line).doesNotContain("session", "raw-jti-secret", "telemetry");
    }
}
