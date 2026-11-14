package com.flarefitness.backend.repository.siem;

import com.flarefitness.backend.entity.siem.SiemSecurityEvent;
import java.time.LocalDateTime;
import java.util.List;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.repository.query.Param;

public interface SiemSecurityEventRepository extends JpaRepository<SiemSecurityEvent, String> {
    long countByExportedAtIsNull();
    List<SiemSecurityEvent> findByExportedAtIsNullOrderByCreatedAtAsc(Pageable pageable);

    @Query("""
            select e from SiemSecurityEvent e
            where e.eventTimestamp >= :from and e.eventTimestamp < :to
              and ((:accountId is not null and (e.actorUserId = :accountId or e.targetUserId = :accountId))
                or (:sourceIp is not null and e.sourceIp = :sourceIp))
            order by e.eventTimestamp desc, e.id desc
            """)
    Page<SiemSecurityEvent> findIncidentEvidence(@Param("accountId") String accountId,
                                                @Param("sourceIp") String sourceIp,
                                                @Param("from") LocalDateTime from,
                                                @Param("to") LocalDateTime to,
                                                Pageable pageable);

    @Modifying
    @Query(value = """
            DELETE FROM siem_security_events
            WHERE event_timestamp < :cutoff
              AND exported_at IS NOT NULL
              AND NOT EXISTS (
                  SELECT 1 FROM siem_auth_finding_events afe
                  JOIN siem_auth_findings af ON af.id=afe.finding_id
                  JOIN siem_incidents i ON i.id=af.incident_id AND i.status<>'CLOSED'
                  WHERE afe.event_id=siem_security_events.id
              )
              AND NOT EXISTS (SELECT 1 FROM siem_evidence_pins p WHERE p.event_id=siem_security_events.id)
              AND NOT EXISTS (SELECT 1 FROM siem_response_actions r WHERE r.verified_event_id=siem_security_events.id)
              AND NOT EXISTS (SELECT 1 FROM siem_containment_actions c WHERE c.verified_event_id=siem_security_events.id)
              AND NOT EXISTS (
                  SELECT 1 FROM sensitive_action_confirmations sac
                  WHERE sac.observed_attempt_id=siem_security_events.id AND sac.state='PENDING'
                    AND sac.expires_at>UTC_TIMESTAMP(6)
              )
            LIMIT 1000
            """, nativeQuery = true)
    int purgeProcessedBefore(@Param("cutoff") LocalDateTime cutoff);

}
