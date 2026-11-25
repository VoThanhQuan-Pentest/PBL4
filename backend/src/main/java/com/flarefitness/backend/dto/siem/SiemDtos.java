package com.flarefitness.backend.dto.siem;

import com.flarefitness.backend.entity.siem.IncidentClassification;
import com.flarefitness.backend.entity.siem.IncidentNature;
import com.flarefitness.backend.entity.siem.IncidentConclusion;
import com.flarefitness.backend.entity.siem.IncidentSeverity;
import com.flarefitness.backend.entity.siem.IncidentStatus;
import com.flarefitness.backend.entity.siem.IncidentOrigin;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import jakarta.validation.constraints.Pattern;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;

public final class SiemDtos {
    private SiemDtos() {
    }

    public record Overview(
            long openIncidents,
            long newIncidents,
            long inProgressIncidents,
            long incidentsLast24Hours,
            Map<IncidentSeverity, Long> bySeverity,
            Map<IncidentClassification, Long> byClassification,
            LocalDateTime lastIngestionSuccess,
            boolean elasticsearchAvailable
    ) {
    }

    public enum IncidentScope {
        OPEN,
        ALL
    }

    public enum IncidentSort {
        PRIORITY,
        COMPLETED,
        LATEST
    }

    public enum TransitionAction {
        CLAIM,
        UNCLAIM,
        CLOSE,
        REOPEN
    }

    public record Capabilities(String role, List<TransitionAction> actions,
                               boolean canRevokeCustomerSessions) {
    }

    public record TransitionIncident(
            @NotNull Long expectedVersion,
            @NotNull TransitionAction action,
            @Size(max = 2000) String reason,
            IncidentConclusion conclusion,
            @Size(max = 2000) String note
    ) {
        public TransitionIncident(Long expectedVersion, TransitionAction action, String reason, IncidentConclusion conclusion) {
            this(expectedVersion, action, reason, conclusion, null);
        }
    }

    public record RevokeSessions(
            @NotNull Long expectedVersion,
            @NotBlank @Pattern(regexp = "[A-Za-z0-9_-]{8,64}") String requestId,
            @NotBlank @Size(min = 10, max = 2000) String reason,
            @Size(max=64) String targetUserId
    ) {
        public RevokeSessions(Long expectedVersion,String requestId,String reason){this(expectedVersion,requestId,reason,null);}
    }

    public record SessionRevocationResult(String id, String incidentId, String targetUserId,
                                          String actorUserId, long newAuthVersion,
                                          LocalDateTime effectiveAt, boolean sessionsInvalidated) {
    }

    /** Only server-authored, allowlisted fields; never request bodies, URLs or credentials. */
    public record SecurityEventEvidence(String id, LocalDateTime eventTimestamp,
                                        String eventType, String action, String outcome,
                                        String sourceIp, String routeGroup, Integer httpStatus,
                                        String userAgentFamily, String traceId,
                                        String demoLabel) { }

    public record DashboardSummary(
            LocalDateTime from,
            LocalDateTime to,
            long totalIncidents,
            long investigateIncidents,
            long potentialNoiseIncidents,
            long closedIncidents,
            Map<IncidentSeverity, Long> bySeverity,
            Map<IncidentStatus, Long> byStatus,
            Map<IncidentClassification, Long> byClassification,
            Map<IncidentOrigin, Long> byOrigin
    ) {
    }

    /** Assigned staff identity only; never expose the underlying account or its credentials. */
    public record AssignedAnalyst(String name, String role) { }

    public record Incident(
            String id,
            String title,
            String serviceId,
            String ruleId,
            String sourceIp,
            LocalDateTime bucketStart,
            String sourceSeverity,
            int score,
            IncidentSeverity severity,
            IncidentClassification classification,
            String classificationReason,
            boolean missingData,
            IncidentStatus status,
            IncidentConclusion conclusion,
            String assigneeUserId,
            boolean manualInvestigateOverride,
            int alertCount,
            int distinctRuleCount,
            LocalDateTime firstSeen,
            LocalDateTime lastSeen,
            LocalDateTime updatedAt,
            long version,
            IncidentOrigin origin,
            String targetUserId,
            IncidentNature nature,
            @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
            AssignedAnalyst assignedAnalyst,
            @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL) LocalDateTime assignedAt,
            String displayCode
    ) {
        public Incident(
            String id,
            String title,
            String serviceId,
            String ruleId,
            String sourceIp,
            LocalDateTime bucketStart,
            String sourceSeverity,
            int score,
            IncidentSeverity severity,
            IncidentClassification classification,
            String classificationReason,
            boolean missingData,
            IncidentStatus status,
            IncidentConclusion conclusion,
            String assigneeUserId,
            boolean manualInvestigateOverride,
            int alertCount,
            int distinctRuleCount,
            LocalDateTime firstSeen,
            LocalDateTime lastSeen,
            LocalDateTime updatedAt,
            long version,
            IncidentOrigin origin,
            String targetUserId,
            IncidentNature nature,
            AssignedAnalyst assignedAnalyst

        ) {
            this(id,title,serviceId,ruleId,sourceIp,bucketStart,sourceSeverity,score,severity,classification,classificationReason,missingData,status,conclusion,assigneeUserId,manualInvestigateOverride,alertCount,distinctRuleCount,firstSeen,lastSeen,updatedAt,version,origin,targetUserId,nature,assignedAnalyst,null,null);
        }
        public Incident {
            if (nature == null) nature = IncidentNature.UNKNOWN;
        }

        public Incident withAssignedAt(LocalDateTime at) {
            return new Incident(id,title,serviceId,ruleId,sourceIp,bucketStart,sourceSeverity,score,severity,classification,classificationReason,missingData,status,conclusion,assigneeUserId,manualInvestigateOverride,alertCount,distinctRuleCount,firstSeen,lastSeen,updatedAt,version,origin,targetUserId,nature,assignedAnalyst,at,displayCode);
        }
        public Incident withAssignedAnalyst(AssignedAnalyst analyst) {
            return new Incident(id, title, serviceId, ruleId, sourceIp, bucketStart, sourceSeverity, score,
                    severity, classification, classificationReason, missingData, status, conclusion,
                    assigneeUserId, manualInvestigateOverride, alertCount, distinctRuleCount, firstSeen,
                    lastSeen, updatedAt, version, origin, targetUserId, nature, analyst, assignedAt, displayCode);
        }

        public Incident(String id, String title, String serviceId, String ruleId, String sourceIp,
                        LocalDateTime bucketStart, String sourceSeverity, int score, IncidentSeverity severity,
                        IncidentClassification classification, String classificationReason, boolean missingData,
                        IncidentStatus status, IncidentConclusion conclusion, String assigneeUserId,
                        boolean manualInvestigateOverride, int alertCount, int distinctRuleCount,
                        LocalDateTime firstSeen, LocalDateTime lastSeen, LocalDateTime updatedAt, long version,
                        IncidentOrigin origin, String targetUserId,
                        IncidentNature nature) {
            this(id, title, serviceId, ruleId, sourceIp, bucketStart, sourceSeverity, score, severity,
                    classification, classificationReason, missingData, status, conclusion, assigneeUserId,
                    manualInvestigateOverride, alertCount, distinctRuleCount, firstSeen, lastSeen, updatedAt,
                    version, origin, targetUserId, nature, null);
        }

        public Incident(String id, String title, String serviceId, String ruleId, String sourceIp,
                        LocalDateTime bucketStart, String sourceSeverity, int score, IncidentSeverity severity,
                        IncidentClassification classification, String classificationReason, boolean missingData,
                        IncidentStatus status, IncidentConclusion conclusion, String assigneeUserId,
                        boolean manualInvestigateOverride, int alertCount, int distinctRuleCount,
                        LocalDateTime firstSeen, LocalDateTime lastSeen, LocalDateTime updatedAt, long version,
                        IncidentOrigin origin, String targetUserId) {
            this(id, title, serviceId, ruleId, sourceIp, bucketStart, sourceSeverity, score, severity,
                    classification, classificationReason, missingData, status, conclusion, assigneeUserId,
                    manualInvestigateOverride, alertCount, distinctRuleCount, firstSeen, lastSeen, updatedAt,
                    version, origin, targetUserId, IncidentNature.UNKNOWN);
        }
    }

    public record IncidentDetail(Incident incident, List<Note> notes) {
    }

    public record AddNote(@NotBlank @Size(max = 2000) String content) {
    }

    public record Note(String id, String authorUserId, String content, LocalDateTime createdAt) {
    }

    public record History(
            String id,
            String incidentId,
            String actorUserId,
            String action,
            String previousValue,
            String newValue,
            String detail,
            LocalDateTime createdAt
    ) {
    }

    public record AlertRef(
            String id,
            String elasticAlertId,
            String elasticIndex,
            String ruleId,
            String serviceId,
            String sourceIp,
            String sourceSeverity,
            LocalDateTime eventTimestamp
    ) {
    }

    public record TestWindowRequest(
            @NotBlank @Size(max = 150) String name,
            @Size(max = 64) String sourceIp,
            @Size(max = 128) String serviceId,
            @NotNull LocalDateTime startsAt,
            @NotNull LocalDateTime endsAt
    ) {
    }

    public record TestWindow(
            String id,
            String name,
            String sourceIp,
            String serviceId,
            LocalDateTime startsAt,
            LocalDateTime endsAt,
            boolean active,
            String createdByUserId,
            LocalDateTime createdAt,
            LocalDateTime updatedAt,
            long version
    ) {
    }

    public record Status(
            boolean enabled,
            boolean elasticsearchAvailable,
            LocalDateTime lastSuccessAt,
            LocalDateTime lastErrorAt,
            String lastError
    ) {
    }

    public record ElasticDocument(String id, String index, Map<String, Object> source) {
    }

    public record GeoBucket(String countryCode, String countryName, double latitude, double longitude, long count) {
    }
}
