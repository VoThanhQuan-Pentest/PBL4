package com.flarefitness.backend.service.siem;

import org.springframework.jdbc.core.JdbcTemplate;

import java.sql.Types;
import java.time.LocalDateTime;
import java.util.*;

/** Operational DATETIME values are UTC clocks, never JVM-zone-dependent Timestamp instants. */
final class SocUtcRows {
    private SocUtcRows() {}

    static Map<String, Object> one(JdbcTemplate jdbc, String sql, Object... arguments) {
        var rows = query(jdbc, sql, arguments);
        if (rows.size() != 1)
            throw new org.springframework.dao.IncorrectResultSizeDataAccessException(
                    1, rows.size());
        return rows.getFirst();
    }

    static List<Map<String, Object>> query(JdbcTemplate jdbc, String sql, Object... arguments) {
        return jdbc.query(
                sql,
                (row, index) -> {
                    var result = new LinkedHashMap<String, Object>();
                    var metadata = row.getMetaData();
                    for (int column = 1; column <= metadata.getColumnCount(); column++) {
                        int type = metadata.getColumnType(column);
                        Object value =
                                type == Types.TIMESTAMP || type == Types.TIMESTAMP_WITH_TIMEZONE
                                        ? row.getObject(column, LocalDateTime.class)
                                        : row.getObject(column);
                        result.put(metadata.getColumnLabel(column).toLowerCase(Locale.ROOT), value);
                    }
                    return result;
                },
                arguments);
    }
}
