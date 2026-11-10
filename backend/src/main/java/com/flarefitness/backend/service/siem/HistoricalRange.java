package com.flarefitness.backend.service.siem;

import com.flarefitness.backend.exception.BadRequestException;
import java.time.Clock;
import java.time.LocalDateTime;
import java.time.ZoneOffset;

/** Query bounds for retained history; deliberately independent of model training windows. */
public final class HistoricalRange {
    private HistoricalRange() { }
    public static void validate(LocalDateTime from, LocalDateTime to) { validate(from, to, Clock.systemUTC()); }
    public static void validate(LocalDateTime from, LocalDateTime to, Clock clock) {
        if ((from == null) != (to == null)) throw new BadRequestException("Provide both from and to.");
        if (from == null) return;
        if (from.getYear() < 1000 || !from.isBefore(to) || to.isAfter(LocalDateTime.now(clock.withZone(ZoneOffset.UTC))))
            throw new BadRequestException("Select a valid past time range; future timestamps are not allowed.");
    }
}
