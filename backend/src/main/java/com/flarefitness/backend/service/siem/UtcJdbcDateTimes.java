package com.flarefitness.backend.service.siem;

import java.sql.Timestamp;
import java.time.LocalDateTime;

/** Converts values returned by MySQL JDBC without applying the host timezone. */
final class UtcJdbcDateTimes {
    private UtcJdbcDateTimes() { }

    static LocalDateTime from(Object value) {
        if (value instanceof LocalDateTime local) return local;
        if (value instanceof Timestamp timestamp) return timestamp.toLocalDateTime();
        throw new IllegalArgumentException("Expected a MySQL local date-time value.");
    }
}
