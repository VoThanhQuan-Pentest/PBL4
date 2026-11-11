package com.flarefitness.backend.service.siem;
import static org.assertj.core.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;
import com.flarefitness.backend.dto.siem.SiemDtos;
import com.flarefitness.backend.repository.UserRepository;
import com.flarefitness.backend.repository.siem.SiemIncidentRepository;
import java.time.LocalDateTime;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.*;
class SiemWorkspaceTraceScopeTest {
    @Test @SuppressWarnings("unchecked") void onlyLinkedBackendEventIdsCanSupplyRequestTraces() {
        var jdbc=mock(JdbcTemplate.class);var workflow=mock(SiemIncidentService.class);
        var incident=mock(SiemDtos.Incident.class);
        when(incident.firstSeen()).thenReturn(LocalDateTime.now().minusMinutes(1));
        when(incident.lastSeen()).thenReturn(LocalDateTime.now());
        when(incident.sourceIp()).thenReturn("203.0.113.9");
        when(workflow.incidentProjection("case")).thenReturn(incident);
        when(jdbc.query(anyString(),any(RowMapper.class),any(Object[].class))).thenAnswer(call->{
            String sql=call.getArgument(0);
            if(sql.startsWith("SELECT a.observed_attempt_id"))return List.of("verified-backend-event");
            if(sql.startsWith("SELECT DISTINCT trace_id")) {
                assertThat((Object[])call.getRawArguments()[2]).containsExactly("verified-backend-event");
                assertThat(sql).doesNotContain("source_ip","user_id");
                return Arrays.asList("a".repeat(32),"forged request header",null);
            }
            return List.of();
        });
        var service=new SiemWorkspaceService(mock(SiemEvidenceService.class),mock(SiemIncidentRepository.class),workflow,jdbc,mock(UserRepository.class));
        var scope=service.scope("case",50);
        assertThat(scope.eventIds()).containsExactly("verified-backend-event");
        assertThat(scope.verifiedTraceIds()).containsExactly("a".repeat(32));
    }
}
