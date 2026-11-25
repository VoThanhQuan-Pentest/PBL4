package com.flarefitness.backend.service.siem;

import com.flarefitness.backend.entity.siem.SiemIncident;

import java.time.ZoneId;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Locale;
import java.util.Objects;

import org.springframework.jdbc.core.JdbcTemplate;

/** Allocates a daily ordinal in the same transaction that creates the incident. */
final class IncidentDisplayCodes {
    private static final ZoneId VIETNAM = ZoneId.of("Asia/Ho_Chi_Minh");
    private static final DateTimeFormatter DATE = DateTimeFormatter.ofPattern("ddMMyy", Locale.ROOT);

    private IncidentDisplayCodes() {}

    static void assign(JdbcTemplate jdbc, SiemIncident incident) {
        if (incident.getDisplayCode() != null) return;
        var day = incident.getCreatedAt().atOffset(ZoneOffset.UTC).atZoneSameInstant(VIETNAM).toLocalDate();
        jdbc.update("""
                INSERT INTO siem_incident_day_counters (incident_day, last_number) VALUES (?, 1)
                ON DUPLICATE KEY UPDATE last_number = last_number + 1
                """, day);
        int ordinal = Objects.requireNonNull(jdbc.queryForObject(
                "SELECT last_number FROM siem_incident_day_counters WHERE incident_day=? FOR UPDATE",
                Integer.class, day));
        incident.setDisplayCode("INC-" + DATE.format(day) + "-" + String.format(Locale.ROOT, "%05d", ordinal));
    }
}
