package com.flarefitness.backend.service.siem;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;

import java.util.List;
import java.util.Map;

class SocDecoyLineageTest {
    private SiemElasticGateway.ElasticAlert alert(Map<String, Object> context) {
        return new SiemElasticGateway.ElasticAlert(
                "alert",
                ".alerts-security.alerts-flare-lab",
                "2026-11-14T12:00:00Z",
                SocDecoyLineage.RULE,
                "flare-web",
                List.of("203.0.113.8"),
                "high",
                "Decoy",
                context);
    }

    @Test
    void absentOrMismatchedAncestryCannotReachAnAccountLookup() {
        var jdbc = mock(JdbcTemplate.class);
        var service = new SocDecoyLineage(jdbc);
        assertNull(service.resolve(alert(Map.of())));
        String id = "0b847e9f-e688-42ee-9b71-f74745e5c921";
        assertNull(
                service.resolve(
                        alert(
                                Map.of(
                                        "source_event_id",
                                        id,
                                        "source_document_id",
                                        "different",
                                        "source_index",
                                        ".ds-logs-flare.security-lab-2026.11.14-000001"))));
        assertNull(
                service.resolve(
                        alert(
                                Map.of(
                                        "source_event_id",
                                        id,
                                        "source_document_id",
                                        id,
                                        "source_index",
                                        "logs-nginx.access-lab"))));
        verifyNoInteractions(jdbc);
    }
}
