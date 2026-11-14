package com.flarefitness.backend.service.siem;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;

import java.sql.*;
import java.time.LocalDateTime;
import java.util.List;

class SocUtcRowsTest {
    @Test
    void datetimeUsesTheTypedJdbcClockInsteadOfTimestampDefaultTimezone() throws Exception {
        var jdbc = mock(JdbcTemplate.class);
        var row = mock(ResultSet.class);
        var metadata = mock(ResultSetMetaData.class);
        when(row.getMetaData()).thenReturn(metadata);
        when(metadata.getColumnCount()).thenReturn(1);
        when(metadata.getColumnType(1)).thenReturn(Types.TIMESTAMP);
        when(metadata.getColumnLabel(1)).thenReturn("observed_at");
        var expected = LocalDateTime.of(2026, 11, 14, 12, 34, 56);
        when(row.getObject(1, LocalDateTime.class)).thenReturn(expected);
        doAnswer(
                        call -> {
                            RowMapper<?> mapper = call.getArgument(1);
                            return List.of(mapper.mapRow(row, 0));
                        })
                .when(jdbc)
                .query(anyString(), any(RowMapper.class), any(Object[].class));
        assertThat(SocUtcRows.query(jdbc, "SELECT observed_at").getFirst().get("observed_at"))
                .isEqualTo(expected);
        verify(row, never()).getObject(1);
    }
}
