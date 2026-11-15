package com.flarefitness.backend.service.siem;

import com.flarefitness.backend.exception.ResourceNotFoundException;

import jakarta.annotation.PostConstruct;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.*;
import java.util.*;

/** At-least-once invalidations, no business payloads or commands. */
@Service
public class SocChangeFeed {
    public record Watermark(String epoch, long sequence) {
        public String cursor() {
            return epoch + ":" + sequence;
        }
    }

    public record Change(
            long sequence,
            String kind,
            String resourceId,
            long resourceVersion,
            LocalDateTime at) {}

    public record Page(Watermark watermark, boolean reset, List<Change> changes) {}

    private final JdbcTemplate jdbc;
    private final TransactionTemplate transactions;
    private final boolean enabled;

    public SocChangeFeed(
            JdbcTemplate jdbc,
            org.springframework.transaction.PlatformTransactionManager manager,
            @Value("${soc.events.enabled:false}") boolean enabled) {
        this.jdbc = jdbc;
        this.transactions = new TransactionTemplate(manager);
        this.enabled = enabled;
    }

    public boolean enabled() {
        return enabled;
    }

    @org.springframework.transaction.annotation.Transactional(
            propagation = org.springframework.transaction.annotation.Propagation.MANDATORY)
    public void record(String kind, String resource, long version) {
        if (!enabled) return;
        if (!Set.of(
                                "INCIDENT",
                                "IP_BLOCK",
                                "ACCOUNT_RESPONSE",
                                "SESSION_RESPONSE",
                                "RULE_JOB",
                                "RULE_CATALOG",
                                "VALIDATION", "AUTOMATION")
                        .contains(kind)
                || resource == null
                || resource.length() > 64)
            throw new IllegalArgumentException("Invalid change reference.");
        // A non-locking read avoids coupling long business transactions to the delivery counter.
        // Epoch toggles happen only at a quiesced single-backend restart.
        String epoch = current().epoch();
        jdbc.update(
                "INSERT INTO"
                    + " soc_change_outbox(id,epoch,kind,resource_id,resource_version,created_at)"
                    + " VALUES (?,?,?,?,?,?)",
                UUID.randomUUID().toString(),
                epoch,
                kind,
                resource,
                version,
                LocalDateTime.now(ZoneOffset.UTC));
    }

    @PostConstruct
    public void configureEpoch() {
        transactions.executeWithoutResult(
                tx -> {
                    var row =
                            SocUtcRows.one(
                                    jdbc, "SELECT * FROM soc_change_counter WHERE id=1 FOR UPDATE");
                    boolean old =
                            Boolean.TRUE.equals(row.get("enabled"))
                                    || row.get("enabled") instanceof Number n && n.intValue() != 0;
                    if (old != enabled) {
                        // These are replay caches, not incident/evidence records. Toggle forces
                        // fresh snapshots.
                        jdbc.update("DELETE FROM soc_change_feed");
                        jdbc.update("DELETE FROM soc_change_outbox");
                        jdbc.update(
                                "UPDATE soc_change_counter SET epoch=?,sequence_number=0,enabled=?"
                                    + " WHERE id=1",
                                UUID.randomUUID().toString(),
                                enabled);
                    }
                });
    }

    public Watermark watermark() {
        if (!enabled) throw new ResourceNotFoundException("Change feed disabled.");
        return current();
    }

    private Watermark current() {
        return jdbc.queryForObject(
                "SELECT epoch,sequence_number FROM soc_change_counter WHERE id=1",
                (r, n) -> new Watermark(r.getString(1), r.getLong(2)));
    }

    @Scheduled(fixedDelayString = "${soc.events.dispatch-interval-ms:500}")
    public void dispatch() {
        if (!enabled) return;
        transactions.executeWithoutResult(
                tx -> {
                    var counter =
                            SocUtcRows.one(
                                    jdbc,
                                    "SELECT epoch,sequence_number FROM soc_change_counter WHERE"
                                        + " id=1 FOR UPDATE");
                    String epoch = counter.get("epoch").toString();
                    long sequence = ((Number) counter.get("sequence_number")).longValue();
                    // No id>cursor filter here: commit reordering must never strand a pending UUID.
                    var rows =
                            SocUtcRows.query(
                                    jdbc,
                                    "SELECT * FROM soc_change_outbox ORDER BY created_at,id LIMIT"
                                        + " 128 FOR UPDATE SKIP LOCKED");
                    for (var row : rows) {
                        if (epoch.equals(row.get("epoch")))
                            jdbc.update(
                                    "INSERT INTO"
                                        + " soc_change_feed(sequence_number,epoch,kind,resource_id,resource_version,created_at)"
                                        + " VALUES (?,?,?,?,?,?)",
                                    ++sequence,
                                    epoch,
                                    row.get("kind"),
                                    row.get("resource_id"),
                                    row.get("resource_version"),
                                    row.get("created_at"));
                        jdbc.update("DELETE FROM soc_change_outbox WHERE id=?", row.get("id"));
                    }
                    jdbc.update(
                            "UPDATE soc_change_counter SET sequence_number=? WHERE id=1", sequence);
                    jdbc.update(
                            "DELETE FROM soc_change_feed WHERE sequence_number<=? OR created_at<?",
                            Math.max(0, sequence - 100000),
                            LocalDateTime.now(ZoneOffset.UTC).minusHours(24));
                });
    }

    public Page after(String cursor) {
        if (!enabled) throw new ResourceNotFoundException("Change feed disabled.");
        // One consistent database snapshot so retention/epoch changes cannot create a silent gap.
        return transactions.execute(
                tx -> {
                    Watermark mark = current();
                    if (cursor == null || !cursor.matches("[0-9a-f-]{36}:[0-9]{1,18}"))
                        return new Page(mark, true, List.of());
                    String[] split = cursor.split(":");
                    long sequence = Long.parseLong(split[1]);
                    Long first =
                            jdbc.queryForObject(
                                    "SELECT MIN(sequence_number) FROM soc_change_feed", Long.class);
                    if (!mark.epoch().equals(split[0])
                            || sequence > mark.sequence()
                            || first != null && sequence < first - 1
                            || first == null && sequence < mark.sequence())
                        return new Page(mark, true, List.of());
                    var changes =
                            jdbc.query(
                                    "SELECT"
                                        + " sequence_number,kind,resource_id,resource_version,created_at"
                                        + " FROM soc_change_feed WHERE sequence_number>? ORDER BY"
                                        + " sequence_number LIMIT 65",
                                    (r, n) ->
                                            new Change(
                                                    r.getLong(1),
                                                    r.getString(2),
                                                    r.getString(3),
                                                    r.getLong(4),
                                                    r.getObject(5, LocalDateTime.class)),
                                    sequence);
                    return new Page(
                            mark, changes.size() > 64, changes.size() > 64 ? List.of() : changes);
                });
    }
}
