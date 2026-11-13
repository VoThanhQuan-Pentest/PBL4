package com.flarefitness.backend.repository.siem;

import com.flarefitness.backend.entity.siem.SiemIncidentHistory;
import java.util.List;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;

public interface SiemIncidentHistoryRepository extends JpaRepository<SiemIncidentHistory, String> {
    interface ClaimTime {
        String getIncidentId();
        String getActorUserId();
        java.time.LocalDateTime getClaimedAt();
    }
    @org.springframework.data.jpa.repository.Query("""
        select h.incidentId as incidentId, h.actorUserId as actorUserId, max(h.createdAt) as claimedAt
        from SiemIncidentHistory h where h.incidentId in :ids and h.action='CLAIM'
        and not exists (select n.id from SiemIncidentHistory n where n.incidentId=h.incidentId
          and ((n.createdAt>h.createdAt and n.action='CLAIM')
            or (n.createdAt>=h.createdAt and n.action in ('UNCLAIM','CLOSE','REOPEN','NEW_ALERT_REOPENED'))))
        group by h.incidentId,h.actorUserId
        """)
    List<ClaimTime> currentClaims(@org.springframework.data.repository.query.Param("ids") List<String> ids);
    List<SiemIncidentHistory> findTop100ByIncidentIdOrderByCreatedAtDesc(String incidentId);
    Page<SiemIncidentHistory> findAllByOrderByCreatedAtDesc(Pageable pageable);
}
