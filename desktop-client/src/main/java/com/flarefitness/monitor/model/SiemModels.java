package com.flarefitness.monitor.model;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;

public final class SiemModels {
    public record GeoSummary(String sourceStatus,long events,long geolocated,long publicWithoutGeo,Map<String,Long> scopes,List<GeoBucket> locations) { }
    public record BlockWorkspace(Page<IpBlock> blocks,List<Map<String,Object>> ledger,String recurrenceMode,PreventionStatus policy,Map<String,AccountContext> accountContexts) {
        public BlockWorkspace(Page<IpBlock> blocks,List<Map<String,Object>> ledger,String mode,PreventionStatus policy){this(blocks,ledger,mode,policy,Map.of());}
    }
    public record ResponseAccount(String id,String username,String eventId){@Override public String toString(){return username;}}
    public record ResponseTargets(List<ResponseAccount> accounts,String sourceStatus,boolean hasMore){}
    public record AccountBlock(ContainmentAction action,String username,String actorName,String effectiveStatus){}
    public record AuthCorrelationPolicy(String mode,String definitionVersion,long version) { }
    public record AccountIdentity(String id,String username) { }
    public record AccountContext(List<AccountIdentity> accounts,String provenance,String sourceStatus,boolean hasMore) { }
    public record TargetReference(String index,String id) { }
    public record TargetContext(String displayName,List<String> addresses,String provenance,List<TargetReference> evidenceRefs) { }
    public record InvestigationQueueEntry(Incident incident,Map<String,ObservedGroup> observed,String sourceStatus,LocalDateTime firstObservedAt,TargetContext targetContext,AccountContext accountContext,LocalDateTime closedAt) {
        public InvestigationQueueEntry(Incident incident,Map<String,ObservedGroup> observed,String sourceStatus,LocalDateTime firstObservedAt,TargetContext targetContext,AccountContext accountContext){this(incident,observed,sourceStatus,firstObservedAt,targetContext,accountContext,null);}
        public InvestigationQueueEntry(Incident incident,Map<String,ObservedGroup> observed,String sourceStatus,LocalDateTime firstObservedAt,TargetContext targetContext){this(incident,observed,sourceStatus,firstObservedAt,targetContext,null);}
        public InvestigationQueueEntry(Incident incident,Map<String,ObservedGroup> observed,String sourceStatus,LocalDateTime firstObservedAt){this(incident,observed,sourceStatus,firstObservedAt,null);}
        public InvestigationQueueEntry(Incident incident,Map<String,ObservedGroup> observed,String sourceStatus){this(incident,observed,sourceStatus,null,null);}
    }
    public record InvestigationTrend(String hour,long count) { }
    public record InvestigationMetrics(long open,long highOpen,long unassignedOpen,long responsePendingFailed,List<InvestigationTrend> trend) { }
    public record ObservedValue(String value,String index,String id) { }
    public record ObservedGroup(List<ObservedValue> values,boolean hasMore) { }
    public record InvestigationSummary(Incident incident,Map<String,ObservedGroup> observed,
            Map<String,String> workflowContext,String sourceStatus,LocalDateTime from,LocalDateTime to,List<ContainmentAction> containment,LocalDateTime firstObservedAt,TargetContext targetContext,AccountContext accountContext,ResponseTargets responseTargets) {
        public InvestigationSummary(Incident incident,Map<String,ObservedGroup> observed,Map<String,String> workflowContext,String sourceStatus,LocalDateTime from,LocalDateTime to,List<ContainmentAction> containment,LocalDateTime firstObservedAt,TargetContext targetContext,AccountContext accountContext){this(incident,observed,workflowContext,sourceStatus,from,to,containment,firstObservedAt,targetContext,accountContext,null);}
        public InvestigationSummary(Incident incident,Map<String,ObservedGroup> observed,Map<String,String> workflowContext,
                String sourceStatus,LocalDateTime from,LocalDateTime to,List<ContainmentAction> containment,LocalDateTime firstObservedAt,TargetContext targetContext){this(incident,observed,workflowContext,sourceStatus,from,to,containment,firstObservedAt,targetContext,null);}
        public InvestigationSummary(Incident incident,Map<String,ObservedGroup> observed,Map<String,String> workflowContext,
                String sourceStatus,LocalDateTime from,LocalDateTime to,List<ContainmentAction> containment,LocalDateTime firstObservedAt){this(incident,observed,workflowContext,sourceStatus,from,to,containment,firstObservedAt,null);}
        public InvestigationSummary(Incident incident,Map<String,ObservedGroup> observed,Map<String,String> workflowContext,
                String sourceStatus,LocalDateTime from,LocalDateTime to,List<ContainmentAction> containment){this(incident,observed,workflowContext,sourceStatus,from,to,containment,null,null);}
    }
    public record TimelineEntry(String id,String kind,LocalDateTime occurredAt,com.fasterxml.jackson.databind.JsonNode elkHit,
            EvidenceAssociation association,com.fasterxml.jackson.databind.JsonNode details) { }
    public record TimelinePage(List<TimelineEntry> content,String nextCursor,String sourceStatus,LocalDateTime asOf) { }
    public record EvidenceAssociation(String incidentId,String matchType,String provenance) { }
    public record EvidenceItem(com.fasterxml.jackson.databind.JsonNode elkHit,EvidenceAssociation association) { }
    public record EvidencePage(List<EvidenceItem> content,String nextCursor,String sourceStatus) { }
    public record ContainmentAction(String id,String incidentId,String targetUserId,String actorUserId,
            String reason,String durationType,LocalDateTime expiresAt,String status,LocalDateTime createdAt,
            LocalDateTime releasedAt,long version) { }
    /** Client affordances mirror the canonical server role; authorization remains server-side. */
    public static String socRole(User user) {
        if(user==null || user.role()==null)return "OTHER";
        String role=java.text.Normalizer.normalize(user.role(),java.text.Normalizer.Form.NFD)
                .replaceAll("\\p{M}+", "").toLowerCase(java.util.Locale.ROOT)
                .replace('đ','d').replaceAll("[^a-z0-9\\s]"," ").replaceAll("\\s+"," ").trim();
        return switch(role) {
            case "admin","quan tri","quan tri vien" -> "ADMIN";
            case "soc","role soc" -> "SOC";
            default -> "OTHER";
        };
    }

    private SiemModels() {
    }

    public record User(String id, String username, String role, String hoTen, String email, String sdt) {
    }

    public record LoginResponse(String accessToken, long expiresIn, User user) {
    }

    public record Overview(
            long openIncidents,
            long newIncidents,
            long inProgressIncidents,
            long incidentsLast24Hours,
            Map<String, Long> bySeverity,
            Map<String, Long> byClassification,
            LocalDateTime lastIngestionSuccess,
            boolean elasticsearchAvailable
    ) {
    }

    public record DashboardSummary(
            LocalDateTime from,
            LocalDateTime to,
            long totalIncidents,
            long investigateIncidents,
            long potentialNoiseIncidents,
            long closedIncidents,
            Map<String, Long> bySeverity,
            Map<String, Long> byStatus,
            Map<String, Long> byClassification,
            Map<String, Long> byOrigin
    ) {
    }

    public record IncidentQuery(
            int page,
            int size,
            String query,
            String status,
            String severity,
            String classification,
            String scope,
            String sort,
            LocalDateTime from,
            LocalDateTime to,
            String origin,
            String targetUserId,
            boolean mine
    ) {
        public IncidentQuery(int page, int size, String query, String status, String severity,
                             String classification, String scope, String sort,
                             LocalDateTime from, LocalDateTime to) {
            this(page, size, query, status, severity, classification, scope, sort,
                    from, to, null, null, false);
        }
        public static IncidentQuery openPriority() {
            return new IncidentQuery(0, 50, null, null, null, null,
                    "OPEN", "LATEST", null, null);
        }
    }

    public record AssignedAnalyst(String name, String role) { }

    public record Incident(
            String id, String title, String serviceId, String ruleId, String sourceIp,
            LocalDateTime bucketStart, String sourceSeverity, int score, String severity,
            String classification, String classificationReason, boolean missingData,
            String status, String conclusion, String assigneeUserId,
            boolean manualInvestigateOverride, int alertCount, int distinctRuleCount,
            LocalDateTime firstSeen, LocalDateTime lastSeen, LocalDateTime updatedAt, long version,
            String origin, String targetUserId, String nature, AssignedAnalyst assignedAnalyst, LocalDateTime assignedAt,
            String displayCode
    ) {
        public Incident(
            String id, String title, String serviceId, String ruleId, String sourceIp,
            LocalDateTime bucketStart, String sourceSeverity, int score, String severity,
            String classification, String classificationReason, boolean missingData,
            String status, String conclusion, String assigneeUserId,
            boolean manualInvestigateOverride, int alertCount, int distinctRuleCount,
            LocalDateTime firstSeen, LocalDateTime lastSeen, LocalDateTime updatedAt, long version,
            String origin, String targetUserId, String nature, AssignedAnalyst assignedAnalyst

        ) {
            this(id,title,serviceId,ruleId,sourceIp,bucketStart,sourceSeverity,score,severity,classification,classificationReason,missingData,status,conclusion,assigneeUserId,manualInvestigateOverride,alertCount,distinctRuleCount,firstSeen,lastSeen,updatedAt,version,origin,targetUserId,nature,assignedAnalyst,null,null);
        }
        public Incident {
            nature = nature == null || nature.isBlank() ? "UNKNOWN" : nature;
        }

        public Incident withAssignedAt(LocalDateTime at) {
            return new Incident(id,title,serviceId,ruleId,sourceIp,bucketStart,sourceSeverity,score,severity,classification,classificationReason,missingData,status,conclusion,assigneeUserId,manualInvestigateOverride,alertCount,distinctRuleCount,firstSeen,lastSeen,updatedAt,version,origin,targetUserId,nature,assignedAnalyst,at,displayCode);
        }
        public Incident withAssignedAnalyst(AssignedAnalyst analyst) {
            return new Incident(id, title, serviceId, ruleId, sourceIp, bucketStart, sourceSeverity, score, severity,
                    classification, classificationReason, missingData, status, conclusion, assigneeUserId,
                    manualInvestigateOverride, alertCount, distinctRuleCount, firstSeen, lastSeen, updatedAt,
                    version, origin, targetUserId, nature, analyst, assignedAt, displayCode);
        }

        public Incident(String id, String title, String serviceId, String ruleId, String sourceIp,
                        LocalDateTime bucketStart, String sourceSeverity, int score, String severity,
                        String classification, String classificationReason, boolean missingData,
                        String status, String conclusion, String assigneeUserId,
                        boolean manualInvestigateOverride, int alertCount, int distinctRuleCount,
                        LocalDateTime firstSeen, LocalDateTime lastSeen, LocalDateTime updatedAt, long version,
                        String origin, String targetUserId, String nature) {
            this(id, title, serviceId, ruleId, sourceIp, bucketStart, sourceSeverity, score, severity,
                    classification, classificationReason, missingData, status, conclusion, assigneeUserId,
                    manualInvestigateOverride, alertCount, distinctRuleCount, firstSeen, lastSeen, updatedAt,
                    version, origin, targetUserId, nature, null);
        }

        public Incident(String id, String title, String serviceId, String ruleId, String sourceIp,
                        LocalDateTime bucketStart, String sourceSeverity, int score, String severity,
                        String classification, String classificationReason, boolean missingData,
                        String status, String conclusion, String assigneeUserId,
                        boolean manualInvestigateOverride, int alertCount, int distinctRuleCount,
                        LocalDateTime firstSeen, LocalDateTime lastSeen, LocalDateTime updatedAt, long version,
                        String origin, String targetUserId) {
            this(id, title, serviceId, ruleId, sourceIp, bucketStart, sourceSeverity, score, severity,
                    classification, classificationReason, missingData, status, conclusion, assigneeUserId,
                    manualInvestigateOverride, alertCount, distinctRuleCount, firstSeen, lastSeen, updatedAt,
                    version, origin, targetUserId, "UNKNOWN", null);
        }
    }

    public record Note(String id, String authorUserId, String content, LocalDateTime createdAt) {
    }

    public record IncidentDetail(Incident incident, List<Note> notes) {
    }

    public record AlertRef(String id, String elasticAlertId, String elasticIndex, String ruleId,
                           String serviceId, String sourceIp, String sourceSeverity,
                           LocalDateTime eventTimestamp) {
    }

    public record Page<T>(List<T> content, int page, int size, long totalElements, int totalPages, boolean hasNext) {
    }

    public record Status(boolean enabled, boolean elasticsearchAvailable, LocalDateTime lastSuccessAt,
                         LocalDateTime lastErrorAt, String lastError) {
    }

    public record AttackSignature(String id, long version, String kind,
                                  String httpMethod, String pathPrefix, String matchValue,
                                  String severity, String status, String action,
                                  String sourceIncidentId, String createdByUserId,
                                  String approvedByUserId, LocalDateTime createdAt,
                                  LocalDateTime updatedAt, LocalDateTime approvedAt) { }

    public record SignatureTestResult(boolean passed, int passedCases,
                                      int totalCases, String definitionHash) { }

    public record IpBlock(String id, String ipAddress, String reason,
                          String sourceType, String incidentId,
                          String createdByUserId, String revokedByUserId,
                          LocalDateTime startedAt, LocalDateTime expiresAt,
                          LocalDateTime revokedAt, long version) { }

    public record IpIntelligence(String ipAddress, String provider, String status,
                                 String countryCode, String asn, String asName,
                                 Boolean anonymousFlag, Boolean hostingFlag,
                                 Integer abuseScore, Integer totalReports,
                                 Integer distinctReporters, LocalDateTime observedAt,
                                 LocalDateTime expiresAt, String dataProvenance) { }

    public record PreventionStatus(long publishedVersion, Long appliedVersion,
                                   int activeSignatures, long activeIpBlocks,
                                   long blockedRequestsLast24h, long pendingLookups,
                                   String gatewayState, String ipinfoState,
                                   String abuseIpDbState) { }

    public record SessionRevocationResult(String id, String incidentId, String targetUserId,
                                          String actorUserId, long newAuthVersion,
                                          LocalDateTime effectiveAt, boolean sessionsInvalidated) { }

    public record SecurityEventEvidence(String id, LocalDateTime eventTimestamp,
                                        String eventType, String action, String outcome,
                                        String sourceIp, String routeGroup, Integer httpStatus,
                                        String userAgentFamily, String traceId,
                                        String demoLabel) { }

    public record ElasticDocument(String id, String index, Map<String, Object> source) {
    }

    public record GeoBucket(String countryCode, String countryName, Double latitude, Double longitude, long count) {
    }

    public record History(String id, String incidentId, String actorUserId, String action,
                          String previousValue, String newValue, String detail, LocalDateTime createdAt) {
    }

    public record TestWindow(String id, String name, String sourceIp, String serviceId,
                             LocalDateTime startsAt, LocalDateTime endsAt, boolean active,
                             String createdByUserId, LocalDateTime createdAt,
                             LocalDateTime updatedAt, long version) {
    }
}
