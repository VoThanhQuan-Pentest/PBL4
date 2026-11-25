package com.flarefitness.backend.service.siem;

import com.fasterxml.jackson.databind.JsonNode;
import com.flarefitness.backend.entity.siem.*;
import com.flarefitness.backend.exception.BadRequestException;
import com.flarefitness.backend.exception.ConflictException;
import com.flarefitness.backend.exception.ResourceNotFoundException;
import com.flarefitness.backend.repository.siem.SiemIncidentRepository;
import com.flarefitness.backend.security.CurrentUserPrincipal;
import com.flarefitness.backend.dto.siem.SiemDtos;
import com.flarefitness.backend.dto.common.PageResponse;
import jakarta.validation.Valid;
import jakarta.validation.constraints.*;
import java.time.*;
import java.time.temporal.ChronoUnit;
import java.util.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class SiemWorkspaceService {
    @org.springframework.beans.factory.annotation.Autowired private SocChangeFeed changes;
    public record Reference(@NotBlank String index,@NotBlank String id) { }
    public record Create(@NotBlank @Size(max=200) String title,@NotEmpty @Size(max=20) List<@Valid Reference> events) { }
    private final SiemEvidenceService evidence;
    private final SiemIncidentRepository incidents;
    private final SiemIncidentService workflow;
    private final JdbcTemplate jdbc;
    private final com.flarefitness.backend.repository.UserRepository users;
    private final com.flarefitness.backend.repository.siem.SiemSecurityEventRepository securityEvents;
    public SiemWorkspaceService(SiemEvidenceService evidence,SiemIncidentRepository incidents,SiemIncidentService workflow,
            JdbcTemplate jdbc,com.flarefitness.backend.repository.UserRepository users,
            com.flarefitness.backend.repository.siem.SiemSecurityEventRepository securityEvents) {
        this.evidence=evidence;this.incidents=incidents;this.workflow=workflow;this.jdbc=jdbc;this.users=users;this.securityEvents=securityEvents;
    }
    public record EvidenceScope(SiemDtos.Incident incident,SiemEvidenceService.Filter filter,Set<String> references,Set<String> eventIds,boolean fixture) { }
    @Transactional(readOnly=true)
    public boolean evidenceConfirmsCustomerTarget(String incidentId,String targetUserId) {
        if (incidentId == null || targetUserId == null) return false;
        var incident=workflow.incidentProjection(incidentId);
        if (!targetUserId.equals(incident.targetUserId())
                || incident.classificationReason()!=null&&incident.classificationReason().contains("DEMO_ONLY_WORKFLOW_FIXTURE")) return false;
        if (incident.origin()==IncidentOrigin.CORRELATION) {
            Long count=jdbc.queryForObject("""
                SELECT COUNT(DISTINCT e.id) FROM siem_auth_findings f
                JOIN siem_auth_finding_events fe ON fe.finding_id=f.id
                JOIN siem_security_events e ON e.id=fe.event_id
                WHERE f.incident_id=? AND e.target_user_id=?
                  AND e.event_type IN ('AUTH','AUTH_INVESTIGATION','DOMAIN_ACTION')
                """,Long.class,incidentId,targetUserId);
            return count!=null&&count>0;
        }
        if (incident.origin()==IncidentOrigin.ELASTIC || incident.origin()==IncidentOrigin.PREVENTION) {
            for(var reference:jdbc.query("SELECT elastic_index,elastic_id FROM siem_evidence_refs WHERE incident_id=?",(r,n)->new Reference(r.getString(1),r.getString(2)),incidentId)) {
                try {if(targetUserId.equals(authenticatedTarget(incident,evidence.fetch(reference.index(),reference.id())).getId()))return true;}
                catch(BadRequestException|AccessDeniedException|ResourceNotFoundException invalid){ }
            }
            return false;
        }
        if (incident.origin()!=IncidentOrigin.MANUAL) return false;
        for (var reference:jdbc.query("SELECT elastic_index,elastic_id FROM siem_evidence_refs WHERE incident_id=?",
                (r,n)->new Reference(r.getString(1),r.getString(2)),incidentId)) {
            var source=evidence.fetch(reference.index(),reference.id()).path("_source");
            String target=source.path("target").path("user").path("id").asText();
            if(target.isBlank())target=source.path("user").path("id").asText();
            if(targetUserId.equals(target))return true;
        }
        return false;
    }
    public record ResponseAccount(String id,String username,String eventId) { }
    public record ResponseTargets(List<ResponseAccount> accounts,String sourceStatus,boolean hasMore) { }
    public record ResolvedAccount(String id,String eventId) { }
    @Transactional(readOnly=true)
    public ResponseTargets responseTargets(String id) {
        var incident=workflow.incidentProjection(id);
        if (SocDecoyLineage.RULE.equals(incident.ruleId())) {
            var direct = directDecoyAccounts(id, null);
            return new ResponseTargets(direct, direct.isEmpty() ? "NO_AUTHENTICATED_EVENT" : "AVAILABLE", false);
        }
        if(incident.classificationReason()!=null && incident.classificationReason().contains("DEMO_ONLY_WORKFLOW_FIXTURE"))
            return new ResponseTargets(List.of(),"NO_AUTHENTICATED_EVENT",false);
        if(incident.targetUserId()!=null && incident.origin()!=IncidentOrigin.ELASTIC && incident.origin()!=IncidentOrigin.PREVENTION) {
            var user=users.findById(incident.targetUserId()).filter(u->!Boolean.TRUE.equals(u.getDeleted()) && "ROLE_CUSTOMER".equals(CurrentUserPrincipal.toAuthority(u.getRole())));
            if(user.isPresent() && evidenceConfirmsCustomerTarget(id,user.get().getId()))
                return new ResponseTargets(List.of(new ResponseAccount(user.get().getId(),user.get().getUsername(),null)),"AVAILABLE",false);
            return new ResponseTargets(List.of(),"NO_AUTHENTICATED_EVENT",false);
        }
        var accounts=authenticatedAccounts(incident,null);
        boolean more=accounts.size()>100;
        return new ResponseTargets(accounts.stream().limit(100).toList(),more?"PARTIAL":accounts.isEmpty()?"NO_AUTHENTICATED_EVENT":"AVAILABLE",more);
    }
    private List<ResponseAccount> authenticatedAccounts(SiemDtos.Incident incident,String selected) {
        if (SocDecoyLineage.RULE.equals(incident.ruleId())) return directDecoyAccounts(incident.id(), selected);
        if(!"flare-web".equals(incident.serviceId()) || incident.sourceIp()==null || incident.firstSeen()==null || incident.lastSeen()==null
                || incident.classificationReason()!=null && incident.classificationReason().contains("DEMO_ONLY_WORKFLOW_FIXTURE"))return List.of();
        LocalDateTime to=incident.lastSeen(),from=incident.firstSeen().minusMinutes(5);if(from.isBefore(to.minusMinutes(30)))from=to.minusMinutes(30);
        List<Object> params=new ArrayList<>(List.of(incident.sourceIp(),from,to));
        if(selected!=null)params.add(selected);
        return jdbc.query("""
            SELECT e.actor_user_id,u.username,MAX(e.id) AS event_id FROM siem_security_events e
            JOIN tbl_nguoi_dung u ON BINARY u.id=BINARY e.actor_user_id
            WHERE e.source_ip=? AND e.event_timestamp>=? AND e.event_timestamp<=? AND e.demo_label IS NULL
              AND u.is_deleted=FALSE AND LOWER(u.role) IN ('customer','role_customer','khach hang','khách hàng')
              AND (e.event_type='HTTP_REQUEST' OR (e.event_type='AUTH' AND e.action='LOGIN' AND e.outcome='SUCCESS'))
            """+(selected==null?"":" AND e.actor_user_id=? ")+" GROUP BY e.actor_user_id,u.username ORDER BY u.username,e.actor_user_id LIMIT 101",
            (r,n)->new ResponseAccount(r.getString(1),r.getString(2),r.getString(3)),params.toArray());
    }
    private List<ResponseAccount> directDecoyAccounts(String incident, String selected) {
        var parameters = new ArrayList<Object>(); parameters.add(incident);
        if (selected != null) parameters.add(selected);
        return jdbc.query("""
                SELECT e.actor_user_id,u.username,MIN(e.id) AS event_id
                FROM siem_incident_source_events l JOIN siem_security_events e ON BINARY e.id=BINARY l.event_id
                JOIN tbl_nguoi_dung u ON BINARY u.id=BINARY e.actor_user_id
                WHERE l.incident_id=? AND l.rule_id='flare-lab-decoy-access'
                  AND e.action='DECOY_ACCESS' AND e.source_identity_kind='AUTHENTICATED'
                  AND u.is_deleted=FALSE AND LOWER(u.role) IN ('customer','role_customer','khach hang','khách hàng')
                """ + (selected == null ? "" : " AND e.actor_user_id=? ")
                + " GROUP BY e.actor_user_id,u.username ORDER BY e.actor_user_id LIMIT 101",
                (r,n) -> new ResponseAccount(r.getString(1),r.getString(2),r.getString(3)), parameters.toArray());
    }
    public void requireSourceSession(String incident, String session) {
        var projection = workflow.incidentProjection(incident);
        if (!SocDecoyLineage.RULE.equals(projection.ruleId())) return;
        Integer count = jdbc.queryForObject("""
                SELECT COUNT(*) FROM siem_incident_source_events l JOIN siem_security_events e ON BINARY e.id=BINARY l.event_id
                WHERE l.incident_id=? AND l.rule_id='flare-lab-decoy-access'
                  AND e.source_identity_kind='AUTHENTICATED' AND e.source_session_id=?
                """, Integer.class, incident, session);
        if (count == null || count == 0)
            throw new AccessDeniedException("This session is not directly linked to the decoy event.");
    }
    public String sourceSession(String incident) {
        if (!SocDecoyLineage.RULE.equals(workflow.incidentProjection(incident).ruleId())) return null;
        var ids=jdbc.query("SELECT DISTINCT e.source_session_id FROM siem_incident_source_events l JOIN siem_security_events e ON BINARY e.id=BINARY l.event_id WHERE l.incident_id=? AND e.source_identity_kind='AUTHENTICATED' AND e.source_session_id IS NOT NULL LIMIT 2",
                (r,n)->r.getString(1),incident);
        return ids.size()==1?ids.getFirst():null;
    }
    /** Explicit SOC response to a server-authenticated account, never inferred from a supplied username. */
    public ResolvedAccount resolveResponseAccount(String id,String selected) {
        var incident=workflow.incidentProjection(id);
        if(incident.origin()!=IncidentOrigin.ELASTIC && incident.origin()!=IncidentOrigin.PREVENTION) {
            var targets=responseTargets(id);
            if(targets.accounts().size()!=1 || selected!=null && !selected.equals(targets.accounts().getFirst().id()))
                throw new AccessDeniedException("No verified customer account for this incident.");
            String account=targets.accounts().getFirst().id();
            var events=jdbc.query("SELECT e.id FROM siem_auth_findings f JOIN siem_auth_finding_events fe ON fe.finding_id=f.id JOIN siem_security_events e ON e.id=fe.event_id WHERE f.incident_id=? AND e.target_user_id=? ORDER BY e.event_timestamp DESC,e.id LIMIT 1",(r,n)->r.getString(1),id,account);
            return new ResolvedAccount(account,events.isEmpty()?null:events.getFirst());
        }
        var targets=authenticatedAccounts(incident,selected);
        if(selected==null && targets.size()!=1)throw new BadRequestException(targets.isEmpty()?"No authenticated customer in this incident.":"Select the customer account in this incident.");
        if(targets.isEmpty())throw new AccessDeniedException("Selected customer is not authenticated in this incident's IP/time window.");
        return new ResolvedAccount(targets.getFirst().id(),targets.getFirst().eventId());
    }
    public record LinkAccountTarget(@NotNull @Min(0) Long expectedVersion,@NotNull @Valid Reference event,
                                    @NotBlank @Size(min=10,max=2000) String reason) { }
    @Transactional
    public SiemDtos.Incident linkAccountTarget(String id,LinkAccountTarget input,Authentication authentication) {
        if (SocDecoyLineage.RULE.equals(workflow.incidentProjection(id).ruleId()))
            throw new BadRequestException("Decoy response accounts come only from direct source evidence.");
        if(authentication==null || !(authentication.getPrincipal() instanceof CurrentUserPrincipal actor)
                || !Set.of("ROLE_SOC","ROLE_ADMIN").contains(CurrentUserPrincipal.toAuthority(actor.getUser().getRole())))
            throw new AccessDeniedException("SOC permission required.");
        var incident=incidents.findById(id).orElseThrow(()->new ResourceNotFoundException("Incident not found."));
        if(!incident.getVersion().equals(input.expectedVersion()))throw new ConflictException("Incident changed; refresh before selecting the account.");
        if(incident.getStatus()!=IncidentStatus.IN_PROGRESS || !actor.getUser().getId().equals(incident.getAssigneeUserId()))
            throw new AccessDeniedException("Claim this incident before selecting its account.");
        if(incident.getOrigin()!=IncidentOrigin.ELASTIC && incident.getOrigin()!=IncidentOrigin.PREVENTION)
            throw new BadRequestException("Account selection applies to IP detection incidents.");
        if(input.reason()==null || input.reason().trim().length()<10 || input.reason().trim().length()>2000)
            throw new BadRequestException("Account selection reason must contain 10–2000 characters.");
        var hit=evidence.fetch(input.event().index(),input.event().id());
        var target=authenticatedTarget(workflow.incidentProjection(id),hit);
        if(incident.getTargetUserId()!=null && !incident.getTargetUserId().equals(target.getId()))
            throw new ConflictException("This incident already has a different response account.");
        LocalDateTime now=LocalDateTime.now(ZoneOffset.UTC);
        incident.setTargetUserId(target.getId());incident.setUpdatedAt(now);incidents.saveAndFlush(incident);
        jdbc.update("INSERT IGNORE INTO siem_evidence_refs (incident_id,elastic_index,elastic_id,trace_id,created_at) VALUES (?,?,?,?,?)",
            id,hit.path("_index").asText(),hit.path("_id").asText(),hit.path("_source").path("trace").path("id").asText(null),now);
        jdbc.update("INSERT INTO siem_incident_history (id,incident_id,actor_user_id,action,detail,ngay_tao) VALUES (?,?,?,?,?,?)",
            "siem-history-"+UUID.randomUUID(),id,actor.getUser().getId(),"ACCOUNT_TARGET_LINKED",input.reason().trim()+" · account "+target.getUsername()+" · verified event "+input.event().id(),now);
        return workflow.incidentProjection(id);
    }
    private com.flarefitness.backend.entity.User authenticatedTarget(SiemDtos.Incident incident,JsonNode hit) {
        if(!"flare-web".equals(incident.serviceId()) || incident.sourceIp()==null
                || incident.classificationReason()!=null&&incident.classificationReason().contains("DEMO_ONLY_WORKFLOW_FIXTURE"))
            throw new AccessDeniedException("A live IP incident is required.");
        var source=hit.path("_source");String account=source.path("user").path("id").asText();
        if(!"flare.security".equals(source.path("event").path("dataset").asText()) || account.isBlank())
            throw new BadRequestException("Select an authenticated security log with user.id.");
        var event=securityEvents.findById(source.path("event").path("id").asText())
            .orElseThrow(()->new BadRequestException("Server event is unavailable for this ELK reference."));
        boolean authenticated="HTTP_REQUEST".equals(event.getEventType()) || "AUTH".equals(event.getEventType())&&"LOGIN".equals(event.getAction())&&"SUCCESS".equals(event.getOutcome());
        LocalDateTime from=incident.firstSeen().minusMinutes(5),to=incident.lastSeen();if(from.isBefore(to.minusMinutes(30)))from=to.minusMinutes(30);
        LocalDateTime elkAt;
        try{elkAt=OffsetDateTime.parse(source.path("@timestamp").asText()).atZoneSameInstant(ZoneOffset.UTC).toLocalDateTime();}
        catch(RuntimeException invalid){throw new BadRequestException("Evidence timestamp is invalid.");}
        if(!authenticated || event.getDemoLabel()!=null || !account.equals(event.getActorUserId())
                || !incident.sourceIp().equals(event.getSourceIp()) || !incident.sourceIp().equals(source.path("source").path("ip").asText())
                || event.getEventTimestamp().isBefore(from) || event.getEventTimestamp().isAfter(to)
                || Duration.between(event.getEventTimestamp(),elkAt).abs().compareTo(Duration.ofMillis(1))>0)
            throw new AccessDeniedException("The authenticated event must match this incident's IP and time window.");
        return users.findById(account).filter(u->!Boolean.TRUE.equals(u.getDeleted())
                && "ROLE_CUSTOMER".equals(CurrentUserPrincipal.toAuthority(u.getRole())))
            .orElseThrow(()->new AccessDeniedException("Only a verified customer account can be selected."));
    }
    @Transactional(readOnly=true)
    public EvidenceScope scope(String id,int size) {
        if(size<1 || size>100)throw new BadRequestException("Evidence page size must be 1–100.");
        var incident=workflow.incidentProjection(id);
        Set<String> refs=new HashSet<>(jdbc.query("SELECT elastic_index,elastic_id FROM siem_evidence_refs WHERE incident_id=?",
                (r,n)->r.getString(1)+"\n"+r.getString(2),id));
        Set<String> ids=new HashSet<>();
        refs.addAll(jdbc.query("SELECT source_index,source_document_id FROM siem_incident_source_events WHERE incident_id=?",(r,n)->r.getString(1)+"\n"+r.getString(2),id));
        ids.addAll(jdbc.query("SELECT event_id FROM siem_incident_source_events WHERE incident_id=?",(r,n)->r.getString(1),id));
        ids.addAll(jdbc.query("SELECT r.source_event_id FROM siem_signature_requests r JOIN siem_recurrence_episodes e ON e.id=r.episode_id WHERE e.incident_id=?",(r,n)->r.getString(1),id));
        ids.addAll(jdbc.query("SELECT e.event_id FROM siem_auth_finding_events e JOIN siem_auth_findings f ON f.id=e.finding_id WHERE f.incident_id=?",(r,n)->r.getString(1),id));
        LocalDateTime from=incident.firstSeen().minusMinutes(5),to=incident.lastSeen().plusMinutes(5);
        if(Duration.between(from,to).compareTo(Duration.ofDays(30))>0)from=to.minusDays(30);
        return new EvidenceScope(incident,new SiemEvidenceService.Filter(from,to,null,null,incident.sourceIp(),incident.targetUserId(),size),Set.copyOf(refs),Set.copyOf(ids),
                incident.classificationReason()!=null&&incident.classificationReason().contains("DEMO_ONLY_WORKFLOW_FIXTURE"));
    }
    @Transactional(readOnly=true)
    public SiemEvidenceService.Page incidentEvidence(String id,String cursor,int size) {
        return incidentEvidence(id,cursor,size,true);
    }
    @Transactional(readOnly=true)
    public SiemEvidenceService.Page incidentEvidence(String id,String cursor,int size,boolean includeRelated) {
        var scope=scope(id,size);
        if(scope.fixture() || scope.references().isEmpty()&&scope.eventIds().isEmpty()&&(!includeRelated || scope.incident().sourceIp()==null&&scope.incident().targetUserId()==null))
            return new SiemEvidenceService.Page(List.of(),null,"NO_DETECTION_LOG");
        return evidence.search(scope.filter(),cursor,id,scope.references(),scope.eventIds(),includeRelated&&scope.references().isEmpty());
    }
    @Transactional(readOnly=true)
    public PageResponse<SiemDtos.SecurityEventEvidence> incidentSecurityEvents(String id,int page,int size) {
        if(page<0||size<1||size>200)throw new BadRequestException("Invalid security-event page.");
        var incident=workflow.incidentProjection(id);
        LocalDateTime from=incident.firstSeen().minusMinutes(5),to=incident.lastSeen().plusMinutes(5);
        if(Duration.between(from,to).compareTo(Duration.ofDays(30))>0)from=to.minusDays(30);
        var result=securityEvents.findIncidentEvidence(incident.targetUserId(),incident.sourceIp(),from,to,
                org.springframework.data.domain.PageRequest.of(page,size)).map(event->new SiemDtos.SecurityEventEvidence(
                        event.getId(),event.getEventTimestamp(),event.getEventType(),event.getAction(),event.getOutcome(),
                        event.getSourceIp(),event.getRouteGroup(),event.getHttpStatus(),event.getUserAgentFamily(),
                        event.getTraceId(),event.getDemoLabel()));
        return PageResponse.from(result);
    }
    @Transactional
    public SiemDtos.Incident create(Create input,Authentication authentication) {
        if (authentication==null || !(authentication.getPrincipal() instanceof CurrentUserPrincipal actor))
            throw new AccessDeniedException("SOC session required.");
        List<JsonNode> hits=input.events.stream().map(ref->evidence.fetch(ref.index,ref.id)).toList();
        List<LocalDateTime> times=hits.stream().map(hit->{
            try { return OffsetDateTime.parse(hit.path("_source").path("@timestamp").asText()).atZoneSameInstant(ZoneOffset.UTC).toLocalDateTime(); }
            catch (RuntimeException e) { throw new BadRequestException("Evidence timestamp missing or invalid."); }
        }).sorted().toList();
        Set<String> ips=new HashSet<>();
        hits.forEach(hit->{String ip=hit.path("_source").path("source").path("ip").asText();if(!ip.isBlank())ips.add(ip);});
        LocalDateTime now=LocalDateTime.now(ZoneOffset.UTC);
        SiemIncident incident=new SiemIncident();
        incident.setId("siem-incident-"+UUID.randomUUID());incident.setGroupingKey("manual:"+UUID.randomUUID());
        incident.setOrigin(IncidentOrigin.MANUAL);
        incident.setNature(IncidentNature.UNKNOWN);incident.setSourceIp(ips.size()==1?ips.iterator().next():null);
        Set<String> targets=new HashSet<>();
        for(JsonNode hit:hits){var source=hit.path("_source");String target=source.path("target").path("user").path("id").asText();
            if(target.isBlank())target=source.path("user").path("id").asText();if(!target.isBlank())targets.add(target);
        }
        if(targets.size()==1)users.findById(targets.iterator().next()).filter(u->!Boolean.TRUE.equals(u.getDeleted()))
            .ifPresent(u->incident.setTargetUserId(u.getId()));
        incident.setTitle(input.title.trim());incident.setRuleId("MANUAL_EVENT_REFERENCE");incident.setSourceSeverity("medium");
        incident.setScore(0);incident.setSeverity(IncidentSeverity.MEDIUM);incident.setClassification(IncidentClassification.INVESTIGATE);
        incident.setClassificationReason("Manual investigation from verified Elasticsearch event references; no automatic detection asserted.");
        incident.setMissingData(false);incident.setStatus(IncidentStatus.NEW);incident.setConclusion(IncidentConclusion.UNREVIEWED);
        incident.setFirstSeen(times.getFirst());incident.setLastSeen(times.getLast());incident.setBucketStart(times.getFirst().truncatedTo(ChronoUnit.HOURS));
        incident.setAlertCount(0);incident.setDistinctRuleCount(0);incident.setCreatedAt(now);incident.setUpdatedAt(now);
        IncidentDisplayCodes.assign(jdbc, incident);
        incidents.saveAndFlush(incident);
        for(JsonNode hit:hits) jdbc.update("INSERT IGNORE INTO siem_evidence_refs (incident_id,elastic_index,elastic_id,trace_id,created_at) VALUES (?,?,?,?,?)",
                incident.getId(),hit.path("_index").asText(),hit.path("_id").asText(),hit.path("_source").path("trace").path("id").asText(null),now);
        jdbc.update("INSERT INTO siem_incident_history (id,incident_id,actor_user_id,action,detail,ngay_tao) VALUES (?,?,?,?,?,?)",
                "siem-history-"+UUID.randomUUID(),incident.getId(),actor.getUser().getId(),"MANUAL_CASE_CREATED","Verified ELK references: "+hits.size(),now);
        if(changes!=null)changes.record("INCIDENT",incident.getId(),incident.getVersion());
        return workflow.getIncident(incident.getId()).incident();
    }
}
