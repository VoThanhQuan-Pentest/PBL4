package com.flarefitness.backend.service.siem;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.sql.Timestamp;
import java.time.LocalDateTime;
import org.junit.jupiter.api.Test;

class UtcJdbcDateTimesTest {
    @Test
    void keepsMysqlTimestampFieldsAsLocalUtcValues() {
        var expected = LocalDateTime.parse("2026-10-19T23:00:00.123456");
        assertThat(UtcJdbcDateTimes.from(Timestamp.valueOf(expected))).isEqualTo(expected);
        assertThat(UtcJdbcDateTimes.from(expected)).isEqualTo(expected);
    }

    @Test
    void rejectsUnknownJdbcTimeTypes() {
        assertThatThrownBy(() -> UtcJdbcDateTimes.from("2026-10-19T23:00:00"))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
