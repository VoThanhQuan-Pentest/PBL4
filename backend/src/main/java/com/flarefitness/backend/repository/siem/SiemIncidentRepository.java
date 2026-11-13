package com.flarefitness.backend.repository.siem;

import com.flarefitness.backend.entity.siem.IncidentStatus;
import com.flarefitness.backend.entity.siem.IncidentSeverity;
import com.flarefitness.backend.entity.siem.IncidentClassification;
import com.flarefitness.backend.entity.siem.IncidentOrigin;
import com.flarefitness.backend.entity.siem.SiemIncident;
import java.time.LocalDateTime;
import java.util.Optional;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;

public interface SiemIncidentRepository
        extends JpaRepository<SiemIncident, String>, JpaSpecificationExecutor<SiemIncident> {
    @org.springframework.data.jpa.repository.Query(value="""
        SELECT (SELECT COUNT(*) FROM siem_ip_blocks b LEFT JOIN siem_prevention_policies p
                  ON p.version=CASE WHEN b.revoked_at IS NULL THEN b.published_policy_version ELSE b.revoke_policy_version END
                WHERE b.incident_id=:id AND p.acknowledged_at IS NULL)
             + (SELECT COUNT(*) FROM siem_containment_actions c WHERE c.incident_id=:id AND c.status IN ('PENDING','FAILED'))
        """,nativeQuery=true)
    long countUnresolvedResponses(@org.springframework.data.repository.query.Param("id") String id);
    Optional<SiemIncident> findByGroupingKey(String groupingKey);
    long countByStatus(IncidentStatus status);
    long countBySeverity(IncidentSeverity severity);
    long countByClassification(IncidentClassification classification);
    long countByTargetUserIdAndOrigin(String targetUserId, IncidentOrigin origin);
    long countByLastSeenGreaterThanEqual(LocalDateTime since);
    Page<SiemIncident> findAllByOrderByLastSeenDesc(Pageable pageable);
}
