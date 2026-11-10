package com.flarefitness.backend.service.siem;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.flarefitness.backend.exception.ResourceNotFoundException;
import java.time.*;
import java.util.*;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class SiemWorkspaceReadService {
    private final JdbcTemplate jdbc;
    private final SiemIncidentService workflow;
    private final SiemWorkspaceService workspace;
    private final SiemPreventionService prevention;
    private final Map<String,Object> catalog;
    private final ObjectMapper mapper;
    private record JourneyCursor(String owner,String incident,LocalDateTime at,String kind,String id,Instant expires) { }
    private final Map<String,JourneyCursor> journeyCursors=new java.util.concurrent.ConcurrentHashMap<>();
    public SiemWorkspaceReadService(JdbcTemplate jdbc,SiemIncidentService workflow,SiemWorkspaceService workspace,SiemPreventionService prevention,ObjectMapper mapper) {
        this.jdbc=jdbc;this.workflow=workflow;this.workspace=workspace;this.prevention=prevention;this.mapper=mapper;
        try(var input=new ClassPathResource("soc-rules-catalog.json").getInputStream()){catalog=mapper.readValue(input,new TypeReference<>(){});}catch(java.io.IOException e){throw new IllegalStateException("Rule catalog missing",e);}
    }
    public Map<String,Object> rules(Authentication auth){
        workflow.capabilities(auth);var result=new LinkedHashMap<>(catalog);
        result.put("gateway_policy",prevention.status(auth));
        result.put("model_policy",jdbc.queryForList("SELECT id,mode,model_version,updated_at FROM siem_postlogin_policy"));
        result.put("configuration_state","DECLARED_BUILD_CONFIGURATION");
        result.put("configuration_note","Nginx/ELK: cấu hình của bản đóng gói; chưa xác minh cấu hình runtime. Gateway: xem published/applied ACK. Không xem tín hiệu là bằng chứng khai thác thành công.");
        return result;
    }
    public Map<String,Object> aiSummary(LocalDateTime from,LocalDateTime to,Authentication auth){
        workflow.capabilities(auth);if(from==null&&to==null){to=LocalDateTime.now(ZoneOffset.UTC);from=to.minusHours(24);}HistoricalRange.validate(from,to);
        var rows=jdbc.queryForList("SELECT /*+ MAX_EXECUTION_TIME(10000) */ model_version,mode,decision,outcome,COUNT(*) AS evaluations,SUM(raw_score IS NOT NULL) AS scored FROM siem_postlogin_decisions WHERE as_of>=? AND as_of<? GROUP BY model_version,mode,decision,outcome ORDER BY model_version,mode,decision,outcome",from,to);
        var shadow=jdbc.queryForList("SELECT /*+ MAX_EXECUTION_TIME(10000) */ model_manifest_sha256,status,recommendation,COUNT(*) AS evaluations,SUM(raw_score IS NOT NULL) AS scored FROM siem_shadow_assessments WHERE as_of>=? AND as_of<? GROUP BY model_manifest_sha256,status,recommendation ORDER BY model_manifest_sha256,status,recommendation",from,to);
        return Map.of("from",from,"to",to,"by_model",rows,"by_shadow_model",shadow,"scope","Retained post-login evaluations, counted per model and mode; not a count of attackers.","automatic_ai_ip_blocking",false);
    }
    public Map<String,Object> journey(String id,Authentication auth){return journey(id,null,auth);}
    @Transactional(readOnly=true)
    public Map<String,Object> journey(String id,String cursor,Authentication auth){
        var role=workflow.capabilities(auth).role();var scope=workspace.scope(id,100);var incident=scope.incident();
        if(("ROLE_SOC_L1".equals(role)&&!"L1".equals(String.valueOf(incident.queueTier())))||("ROLE_SOC_L2".equals(role)&&!"L2".equals(String.valueOf(incident.queueTier()))))throw new ResourceNotFoundException("Incident not in this role's queue.");
        String owner=auth.getName()+"|"+role;
        LocalDateTime from=scope.filter().from(),to=scope.filter().to();
        var modelBounds=jdbc.queryForMap("SELECT MIN(as_of) AS first_as_of,MAX(as_of) AS last_as_of FROM siem_postlogin_decisions WHERE incident_id=?",id);
        if(modelBounds.get("first_as_of")!=null){var modelStart=date(modelBounds.get("first_as_of"));var modelEnd=date(modelBounds.get("last_as_of"));if(modelStart.minusMinutes(15).isBefore(from))from=modelStart.minusMinutes(15);if(modelEnd.plusMinutes(5).isAfter(to))to=modelEnd.plusMinutes(5);}
        String accountName=null;
        if(incident.targetUserId()!=null){var names=jdbc.queryForList("SELECT username FROM tbl_nguoi_dung WHERE id=?",String.class,incident.targetUserId());if(!names.isEmpty())accountName=names.getFirst();}
        List<Object> args=new ArrayList<>();String predicate="1=0";
        if(!scope.fixture()){
            if(incident.targetUserId()!=null){predicate="(e.actor_user_id=? OR e.target_user_id=?)";args.add(incident.targetUserId());args.add(incident.targetUserId());}
            if(!scope.eventIds().isEmpty()){predicate="("+predicate+" OR e.id IN ("+String.join(",",Collections.nCopies(scope.eventIds().size(),"?"))+")";args.addAll(scope.eventIds());predicate+=")";}
        }
        args.add(from);args.add(to);args.add(id);args.add(id);args.add(id);
        String sql="""
            WITH steps AS (
                SELECT e.id,'SECURITY_EVENT' AS kind,e.event_timestamp AS occurred_at,
                    JSON_OBJECT('id',e.id,'event_type',e.event_type,'action',e.action,'outcome',e.outcome,
                        'route_group',e.route_group,'http_method',e.http_method,'http_status',e.http_status,
                        'source_ip',e.source_ip,'actor_user_id',e.actor_user_id,'target_user_id',e.target_user_id,
                        'session_reference',LEFT(e.session_pseudonym,12),'actor_name',u.username,'target_name',t.username) AS details
                FROM siem_security_events e LEFT JOIN tbl_nguoi_dung u ON u.id=e.actor_user_id COLLATE utf8mb4_unicode_ci
                LEFT JOIN tbl_nguoi_dung t ON t.id=e.target_user_id COLLATE utf8mb4_unicode_ci WHERE
            """+predicate+" AND e.event_timestamp>=? AND e.event_timestamp<=?"+"""
                UNION ALL SELECT d.id,'MODEL',d.as_of,
                    JSON_OBJECT('decision',d.decision,'outcome',d.outcome,'operation',d.operation,'model_version',d.model_version,
                        'mode',d.mode,'raw_score',d.raw_score,'normal_percentile',d.normal_percentile,'hold_expires_at',d.hold_expires_at,'reasons_json',d.reasons_json)
                FROM siem_postlogin_decisions d WHERE d.incident_id=?
                UNION ALL SELECT s.id,'MODEL_SHADOW',s.as_of,
                    JSON_OBJECT('recommendation',s.recommendation,'status',s.status,'raw_score',s.raw_score,'model_manifest_sha256',s.model_manifest_sha256,'mode','PILOT_ONLY / SHADOW')
                FROM siem_shadow_assessments s WHERE s.incident_id=?
                UNION ALL SELECT h.id,'WORKFLOW',h.ngay_tao,
                    JSON_OBJECT('action',h.action,'actor_user_id',h.actor_user_id,'detail',h.detail)
                FROM siem_incident_history h WHERE h.incident_id=?
            ) SELECT /*+ MAX_EXECUTION_TIME(10000) */ * FROM steps
            """;
        if(cursor!=null){
            var state=journeyCursors.get(cursor);
            if(state==null||!state.owner.equals(owner)||!state.incident.equals(id)||state.expires.isBefore(Instant.now()))throw new com.flarefitness.backend.exception.BadRequestException("Journey cursor expired. Refresh the incident.");
            sql+=" WHERE occurred_at>? OR (occurred_at=? AND kind>?) OR (occurred_at=? AND kind=? AND id>?)";
            args.add(state.at);args.add(state.at);args.add(state.kind);args.add(state.at);args.add(state.kind);args.add(state.id);
        }
        sql+=" ORDER BY occurred_at,kind,id LIMIT 101";
        var rows=jdbc.queryForList(sql,args.toArray());boolean more=rows.size()>100;if(more)rows.removeLast();
        var entries=new ArrayList<Map<String,Object>>();
        for(var row:rows){
            var item=new LinkedHashMap<String,Object>();String kind=(String)row.get("kind"),eventId=(String)row.get("id");
            item.put("kind",kind);item.put("id",eventId);item.put("occurred_at",date(row.get("occurred_at")));
            item.put("association",!kind.equals("SECURITY_EVENT")||scope.eventIds().contains(eventId)?"DIRECT":"RELATED_ACCOUNT_CONTEXT");
            try{Object details=row.get("details");if(details instanceof byte[] bytes)item.put("details",mapper.readTree(bytes));else item.put("details",mapper.readTree(details.toString()));}
            catch(java.io.IOException invalid){throw new IllegalStateException("Invalid retained journey metadata",invalid);}entries.add(item);
        }
        String next=null;
        if(more){
            journeyCursors.entrySet().removeIf(e->e.getValue().expires.isBefore(Instant.now()));if(journeyCursors.size()>=2000)journeyCursors.remove(journeyCursors.keySet().iterator().next());
            var last=rows.getLast();next=UUID.randomUUID().toString();journeyCursors.put(next,new JourneyCursor(owner,id,date(last.get("occurred_at")),(String)last.get("kind"),(String)last.get("id"),Instant.now().plusSeconds(1800)));
        }
        var result=new LinkedHashMap<String,Object>();result.put("account_name",accountName);result.put("account_id",incident.targetUserId());result.put("entries",entries);result.put("from",from);result.put("to",to);
        result.put("partial",more);result.put("next_cursor",next);result.put("source_status",scope.fixture()?"DEMO_ONLY_WORKFLOW_FIXTURE":entries.isEmpty()?"NO_RETAINED_JOURNEY":"RETAINED_CONTEXT");
        result.put("note","Log còn lưu; bước RELATED_ACCOUNT_CONTEXT là ngữ cảnh, không phải bằng chứng AI đã sử dụng hoặc đã kết luận tấn công. Không có log không có nghĩa không có hành vi.");
        return result;
    }
    private static LocalDateTime date(Object value){return value instanceof java.sql.Timestamp t?t.toLocalDateTime():(LocalDateTime)value;}
}
