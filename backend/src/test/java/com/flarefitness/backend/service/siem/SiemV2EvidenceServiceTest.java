package com.flarefitness.backend.service.siem;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.flarefitness.backend.repository.siem.SiemIncidentRepository;

import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.jdbc.core.JdbcTemplate;

import java.util.*;

class SiemV2EvidenceServiceTest {
    @Test
    void snapshotsRemainBoundedAndNeverPersistArbitraryDetectionFields() throws Exception {
        var jdbc = mock(JdbcTemplate.class);
        var json = new ObjectMapper();
        var service = new SiemV2EvidenceService(jdbc, json, mock(SiemIncidentRepository.class));
        var alert =
                new SiemElasticGateway.ElasticAlert(
                        "owned-alert",
                        "owned-index",
                        "2026-11-14T00:00:00Z",
                        "owned-rule",
                        "flare-web",
                        Collections.nCopies(5000, "203.0.113.1"),
                        "medium",
                        "Title",
                        Map.of(
                                "threshold",
                                "30",
                                "password",
                                "private-value-must-not-be-retained",
                                "query",
                                Map.of("credential", "private-value-must-not-be-retained")));
        service.alert("case", alert);
        var content = ArgumentCaptor.forClass(String.class);
        verify(jdbc)
                .update(
                        anyString(),
                        anyString(),
                        eq("case"),
                        eq("ALERT"),
                        eq("owned-alert"),
                        content.capture(),
                        anyString(),
                        any(),
                        eq("AVAILABLE"),
                        eq(true));
        var retained = json.readTree(content.getValue());
        assertThat(retained.path("source_ips").size()).isEqualTo(50);
        assertThat(retained.path("detection").path("threshold").asText()).isEqualTo("30");
        assertThat(content.getValue()).doesNotContain("password", "credential", "private-value");
        assertThat(content.getValue().getBytes(java.nio.charset.StandardCharsets.UTF_8).length)
                .isLessThan(32768);
    }
}
