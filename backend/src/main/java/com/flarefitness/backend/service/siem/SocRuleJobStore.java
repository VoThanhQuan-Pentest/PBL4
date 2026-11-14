package com.flarefitness.backend.service.siem;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.*;
import java.util.Set;

/** Short transactions around worker state; remote ELK calls never hold these locks. */
@Service
public class SocRuleJobStore {
    private final JdbcTemplate jdbc;
    private final SocChangeFeed changes;

    public SocRuleJobStore(JdbcTemplate jdbc, SocChangeFeed changes) {
        this.jdbc = jdbc;
        this.changes = changes;
    }

    private LocalDateTime now() {
        return LocalDateTime.now(ZoneOffset.UTC);
    }

    @Transactional
    public void recoverStale() {
        var ids =
                jdbc.query(
                        "SELECT id FROM siem_rule_jobs WHERE state='RUNNING' AND started_at<? LIMIT"
                            + " 20 FOR UPDATE SKIP LOCKED",
                        (r, n) -> r.getString(1),
                        now().minusMinutes(2));
        for (String id : ids) {
            jdbc.update("UPDATE siem_rule_jobs SET state='PENDING' WHERE id=?", id);
            changes.record("RULE_JOB", id, 0);
        }
    }

    @Transactional
    public boolean begin(String id) {
        int count =
                jdbc.update(
                        "UPDATE siem_rule_jobs SET state='RUNNING',attempts=attempts+1,started_at=?"
                            + " WHERE id=? AND state IN ('PENDING','UNKNOWN')",
                        now(),
                        id);
        if (count == 1) changes.record("RULE_JOB", id, 0);
        return count == 1;
    }

    @Transactional
    public void applied(String job, String rule, String revision, String hash) {
        int count =
                jdbc.update(
                        "UPDATE siem_rule_catalog SET"
                            + " active_revision=?,active_hash=?,state='APPLIED',version=version+1,updated_at=?"
                            + " WHERE rule_id=? AND (active_revision IS NULL OR active_revision<>?"
                            + " OR active_hash<>?)",
                        revision,
                        hash,
                        now(),
                        rule,
                        revision,
                        hash);
        if (count > 0) changes.record("RULE_CATALOG", rule, 0);
    }

    @Transactional
    public void succeeded(String id, String result) {
        jdbc.update(
                "UPDATE siem_rule_jobs SET"
                    + " state='SUCCEEDED',result_json=?,error_code=NULL,completed_at=? WHERE id=?",
                result,
                now(),
                id);
        changes.record("RULE_JOB", id, 0);
    }

    @Transactional
    public void failed(String id, String state, String code) {
        if (!Set.of("FAILED", "UNKNOWN").contains(state))
            throw new IllegalArgumentException("Invalid worker state.");
        String safe =
                code == null
                        ? "PUBLISHER_UNAVAILABLE"
                        : code.substring(0, Math.min(code.length(), 100));
        jdbc.update(
                "UPDATE siem_rule_jobs SET state=?,error_code=?,completed_at=? WHERE id=?",
                state,
                safe,
                now(),
                id);
        changes.record("RULE_JOB", id, 0);
    }
}
