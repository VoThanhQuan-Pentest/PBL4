package com.flarefitness.backend.service.siem;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.List;

/** Native query-alert ancestry plus the original durable event; never an IP/time guess. */
@Service
public class SocDecoyLineage {
    public static final String RULE = "flare-lab-decoy-access";

    public record Source(
            String eventId,
            String actorId,
            String sessionId,
            String identityKind,
            String ip,
            LocalDateTime at) {}

    private final JdbcTemplate jdbc;

    public SocDecoyLineage(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public Source resolve(SiemElasticGateway.ElasticAlert alert) {
        if (!RULE.equals(alert.ruleId()) || !"flare-web".equals(alert.serviceId())) return null;
        var context = alert.detectionContext();
        Object id = context.get("source_event_id");
        Object document = context.get("source_document_id");
        Object index = context.get("source_index");
        if (!(id instanceof String event)
                || !event.matches("[0-9a-f-]{36}")
                || !event.equals(document)
                || !(index instanceof String name)
                || !name.matches("\\.ds-logs-flare\\.security-lab-[A-Za-z0-9._-]{1,180}"))
            return null;
        List<Source> rows =
                jdbc.query(
                        """
                        SELECT e.id,e.actor_user_id,e.source_session_id,e.source_identity_kind,e.source_ip,e.event_timestamp
                        FROM siem_security_events e
                        LEFT JOIN auth_sessions s ON BINARY s.id=BINARY e.source_session_id AND BINARY s.user_id=BINARY e.actor_user_id
                        WHERE e.id=? AND e.event_type='DECOY' AND e.action='DECOY_ACCESS'
                          AND e.http_method='GET' AND e.http_status=404 AND e.route_group='demo_decoy'
                          AND (e.source_identity_kind='GUEST' AND e.actor_user_id IS NULL AND e.source_session_id IS NULL
                            OR e.source_identity_kind='AUTHENTICATED' AND e.actor_user_id IS NOT NULL
                              AND (e.source_session_id IS NULL OR s.id IS NOT NULL))
                        """,
                        (r, n) ->
                                new Source(
                                        r.getString(1),
                                        r.getString(2),
                                        r.getString(3),
                                        r.getString(4),
                                        r.getString(5),
                                        r.getObject(6, LocalDateTime.class)),
                        event);
        return rows.size() == 1 ? rows.getFirst() : null;
    }
}
