package com.flarefitness.backend.service.siem;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import com.fasterxml.jackson.databind.ObjectMapper;

import org.junit.jupiter.api.Test;

import java.time.*;
import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;

class SiemSyncWorkerTest {
    @Test
    void outageBeyondTwentyFourHoursUsesCheckpointAndUnfinishedWindowKeepsItsCursor() {
        var elastic = mock(SiemElasticGateway.class);
        var ingestion = mock(SiemAlertIngestionService.class);
        var past = LocalDateTime.now(ZoneOffset.UTC).minusHours(48);
        when(elastic.isEnabled()).thenReturn(true);
        when(elastic.openAlertPointInTime()).thenReturn("controlled-pit");
        when(ingestion.checkpointTime()).thenReturn(past);
        var alert =
                new SiemElasticGateway.ElasticAlert(
                        "one",
                        "index",
                        past.atOffset(ZoneOffset.UTC).toString(),
                        "rule",
                        "flare-web",
                        List.of("203.0.113.1"),
                        "medium",
                        "test");
        var calls = new AtomicInteger();
        when(elastic.fetchAlertPage(anyString(), any(), any(), anyList(), eq(500)))
                .thenAnswer(
                        c -> {
                            int n = calls.incrementAndGet();
                            assertThat((LocalDateTime) c.getArgument(1))
                                    .isEqualTo(past.minusMinutes(10));
                            return n <= 20
                                    ? new SiemElasticGateway.AlertPage(
                                            Collections.nCopies(500, alert), List.of(n))
                                    : new SiemElasticGateway.AlertPage(List.of(), List.of());
                        });
        when(ingestion.ingest(anyList()))
                .thenReturn(new SiemAlertIngestionService.IngestionResult(0, 500, past));
        var worker = new SiemSyncWorker(elastic, ingestion, new ObjectMapper());
        worker.synchronize();
        verify(ingestion, never()).completedWindow(any());
        assertThat(calls).hasValue(20);
        worker.synchronize();
        verify(elastic, times(1)).openAlertPointInTime();
        verify(elastic).closePointInTime("controlled-pit");
        verify(ingestion).completedWindow(past.minusMinutes(10).plusHours(6));
    }
}
