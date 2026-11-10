package com.flarefitness.backend.service.siem;

import com.flarefitness.backend.dto.siem.SiemDtos;
import com.flarefitness.backend.entity.siem.*;
import com.flarefitness.backend.exception.BadRequestException;
import com.flarefitness.backend.security.CurrentUserPrincipal;
import java.time.*;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** SQL projection: coverage, grouping and filtering precede counting and pagination. */
@Service
public class SiemConsolidatedQueueService {
    public enum Source { ALL, ELK, AI, ELK_AI }
    public record Query(int page,int size,String q,String status,String severity,String classification,
                        String scope,String sort,LocalDateTime from,LocalDateTime to,boolean mine,Source source) { }
    public record Member(String id,String title,String source,LocalDateTime firstSeen,LocalDateTime lastSeen) { }
    public record Entry(SiemDtos.Incident incident,Map<String,SiemEvidenceService.ValueGroup> observed,
                        String sourceStatus,LocalDateTime firstObservedAt,List<String> sources,
                        String accountName,String accountIdentitySource,String effectiveSeverity,
                        long memberCount,List<Member> members,LocalDateTime occurredFrom,LocalDateTime occurredTo) { }
    public record Page(List<Entry> content,int page,int size,long totalElements,int totalPages,boolean hasNext,String nextCursor) { }
    private record Cursor(List<Object> key,String fingerprint,Instant expires) { }
    private final Map<String,Cursor> cursors=new ConcurrentHashMap<>();
    private final JdbcTemplate jdbc;
    private final SiemIncidentService workflow;
    private final SiemInvestigationService investigation;
    public SiemConsolidatedQueueService(JdbcTemplate jdbc,SiemIncidentService workflow,SiemInvestigationService investigation) {
        this.jdbc=jdbc;this.workflow=workflow;this.investigation=investigation;
    }
    static String channel(String alias) {
        return "CASE WHEN "+alias+".origin='UEBA' AND "+alias+".detector_model_version IS NOT NULL THEN 'AI' "
                +"WHEN "+alias+".origin IN ('ELASTIC','CORRELATION','PREVENTION') AND EXISTS(SELECT 1 FROM siem_shadow_assessments s WHERE s.incident_id="+alias+".id AND s.raw_score IS NOT NULL AND s.recommendation IN ('REVIEW','OPS')) THEN 'ELK_AI_SHADOW' "
                +"WHEN "+alias+".origin IN ('ELASTIC','CORRELATION','PREVENTION') THEN 'ELK' ELSE 'OTHER' END";
    }
    static String untouched(String alias) {
        return alias+".status='NEW' AND "+alias+".assignee_user_id IS NULL AND "+alias+".manual_investigate_override=FALSE "
                +"AND NOT EXISTS (SELECT 1 FROM siem_incident_notes n WHERE n.incident_id="+alias+".id) "
                +"AND NOT EXISTS (SELECT 1 FROM siem_incident_history h WHERE h.incident_id="+alias+".id AND h.action NOT IN ('CREATE','CREATED','INGEST','INGESTED'))";
    }
    @Transactional(readOnly=true)
    public Page list(Query q,String cursor,Authentication authentication) {
        String role=workflow.capabilities(authentication).role();
        if(!(authentication.getPrincipal() instanceof CurrentUserPrincipal user))throw new AccessDeniedException("SOC session required.");
        if(q.page<0||q.size<1||q.size>100)throw new BadRequestException("Invalid queue page.");
        HistoricalRange.validate(q.from,q.to);
        validate(q.status,IncidentStatus.class);validate(q.severity,IncidentSeverity.class);validate(q.classification,IncidentClassification.class);
        if(!Set.of("OPEN","ALL").contains(q.scope)||!Set.of("LATEST","PRIORITY").contains(q.sort))throw new BadRequestException("Invalid queue scope or sort.");
        List<Object> args=new ArrayList<>();StringBuilder where=new StringBuilder("1=1");
        String tier="ROLE_SOC_L1".equals(role)?"L1":"ROLE_SOC_L2".equals(role)?"L2":null;
        if(tier!=null){where.append(" AND i.queue_tier=?");args.add(tier);}
        if(q.mine){where.append(" AND i.assignee_user_id=?");args.add(user.getUser().getId());}
        if(q.from!=null){where.append(" AND i.last_seen>=? AND i.first_seen<?");args.add(q.from);args.add(q.to);}
        if("OPEN".equals(q.scope))where.append(" AND i.status IN ('NEW','IN_PROGRESS')");
        if(q.status!=null){where.append(" AND i.status=?");args.add(q.status);}
        boolean merge=q.source==Source.ALL||q.source==Source.ELK_AI;
        String eligible="c.queue_tier=p.queue_tier AND "+untouched("c")+" AND "+untouched("p")
                +" AND c.channel='ELK' AND p.channel='AI'"
                +" AND (c.target_user_id IS NULL OR c.target_user_id=p.target_user_id)"
                +" AND c.service_id <=> p.service_id"
                +" AND NOT EXISTS (SELECT 1 FROM direct_refs ck WHERE ck.incident_id=c.id AND NOT EXISTS "
                +"(SELECT 1 FROM direct_refs pk WHERE pk.incident_id=p.id AND BINARY pk.evidence_key=BINARY ck.evidence_key))";
        String cte="WITH visible AS (SELECT i.*, "+channel("i")+" AS channel FROM siem_incidents i WHERE "+where+")"
                +IncidentConsolidation.evidenceCtes()+", "
                +"candidate_links AS (SELECT DISTINCT c.id AS child_id,p.id AS parent_id,pc.evidence_count,p.last_seen "
                +"FROM direct_refs ck JOIN direct_refs pk ON BINARY pk.evidence_key=BINARY ck.evidence_key "
                +"JOIN visible c ON c.id=ck.incident_id JOIN visible p ON p.id=pk.incident_id "
                +"JOIN ref_counts pc ON pc.incident_id=p.id WHERE "+eligible+"), "
                +"ranked_links AS (SELECT child_id,parent_id,ROW_NUMBER() OVER(PARTITION BY child_id ORDER BY evidence_count DESC,last_seen DESC,parent_id) AS choice FROM candidate_links), "
                +"members AS (SELECT c.*, "+(merge?"COALESCE(l.parent_id,c.id)":"c.id")+" AS group_id "
                +"FROM visible c LEFT JOIN ranked_links l ON l.child_id=c.id AND l.choice=1), "
                +"grouped_rows AS (SELECT group_id,COUNT(*) AS member_count,MIN(first_seen) AS occurred_from,MAX(last_seen) AS occurred_to,"
                +"MIN(CASE severity WHEN 'URGENT' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 ELSE 3 END) AS severity_rank,"
                +"MIN(CASE classification WHEN 'INVESTIGATE' THEN 0 ELSE 1 END) AS classification_rank,"
                +"MAX(channel IN ('AI','ELK_AI_SHADOW')) AS has_ai,MAX(channel IN ('ELK','ELK_AI_SHADOW')) AS has_elk,MAX(channel='ELK_AI_SHADOW') AS has_shadow FROM members GROUP BY group_id), "
                +"filtered AS (SELECT g.* FROM grouped_rows g WHERE 1=1";
        if(q.source==Source.ELK)cte+=" AND has_elk=1";
        if(q.source==Source.AI)cte+=" AND has_ai=1";
        if(q.source==Source.ELK_AI)cte+=" AND (has_ai=1 OR has_elk=1)";
        if(q.severity!=null){cte+=" AND severity_rank=?";args.add(List.of("URGENT","HIGH","MEDIUM","LOW").indexOf(q.severity));}
        if(q.classification!=null){cte+=" AND EXISTS(SELECT 1 FROM members m WHERE m.group_id=g.group_id AND m.classification=?)";args.add(q.classification);}
        if(q.q!=null&&!q.q.isBlank()){
            if(q.q.length()>200)throw new BadRequestException("Search is limited to 200 characters.");
            cte+=" AND EXISTS(SELECT 1 FROM members m LEFT JOIN tbl_nguoi_dung u ON u.id=m.target_user_id COLLATE utf8mb4_unicode_ci WHERE m.group_id=g.group_id AND (LOWER(m.title) LIKE ? OR LOWER(m.source_ip) LIKE ? OR LOWER(m.rule_id) LIKE ? OR LOWER(u.username) LIKE ?))";
            String term="%"+q.q.toLowerCase(Locale.ROOT).trim()+"%";for(int n=0;n<4;n++)args.add(term);
        }
        cte+=") ";
        long total=Objects.requireNonNull(jdbc.queryForObject(cte+"SELECT /*+ MAX_EXECUTION_TIME(10000) */ COUNT(*) FROM filtered",Long.class,args.toArray()));
        String fingerprint=user.getUser().getId()+"|"+role+"|"+q.size+"|"+q.q+"|"+q.status+"|"+q.severity+"|"+q.classification+"|"+q.scope+"|"+q.sort+"|"+q.from+"|"+q.to+"|"+q.mine+"|"+q.source;
        String[] keys="PRIORITY".equals(q.sort)?new String[]{"classification_rank","severity_rank","occurred_from","occurred_to","group_id"}:new String[]{"occurred_to","group_id"};
        boolean[] descending="PRIORITY".equals(q.sort)?new boolean[]{false,false,false,true,false}:new boolean[]{true,false};
        List<Object> selectArgs=new ArrayList<>(args);String seek="";
        if(cursor!=null){
            Cursor saved=cursors.get(cursor);
            if(saved==null||saved.expires.isBefore(Instant.now())||!saved.fingerprint.equals(fingerprint))throw new BadRequestException("Queue cursor expired or filters changed. Refresh the queue.");
            List<String> alternatives=new ArrayList<>();
            for(int i=0;i<keys.length;i++){List<String> terms=new ArrayList<>();for(int j=0;j<i;j++){terms.add(keys[j]+"=?");selectArgs.add(saved.key.get(j));}terms.add(keys[i]+(descending[i]?"<?":">?"));selectArgs.add(saved.key.get(i));alternatives.add("("+String.join(" AND ",terms)+")");}
            seek=" WHERE "+String.join(" OR ",alternatives);
        } else if(q.page>0)throw new BadRequestException("Use the returned cursor for subsequent pages.");
        StringJoiner order=new StringJoiner(",");for(int i=0;i<keys.length;i++)order.add(keys[i]+(descending[i]?" DESC":" ASC"));
        selectArgs.add(q.size+1);
        var rows=jdbc.queryForList(cte+"SELECT /*+ MAX_EXECUTION_TIME(10000) */ * FROM filtered"+seek+" ORDER BY "+order+" LIMIT ?",selectArgs.toArray());
        boolean more=rows.size()>q.size;if(more)rows.removeLast();
        List<String> ids=rows.stream().map(r->(String)r.get("group_id")).toList();
        Map<String,SiemDtos.Incident> byId=new HashMap<>();workflow.incidentProjections(ids).forEach(i->byId.put(i.id(),i));
        List<SiemDtos.Incident> projections=ids.stream().map(byId::get).toList();
        List<SiemDtos.Incident> incidents=workflow.includeAssignedAnalysts(new com.flarefitness.backend.dto.common.PageResponse<>(projections,0,q.size,projections.size(),1,false)).content();
        Map<String,SiemInvestigationService.QueueEntry> observed=new HashMap<>();
        investigation.queue(incidents,true).forEach(e->observed.put(e.incident().id(),e));
        Map<String,List<Member>> members=new HashMap<>();Map<String,String> names=new HashMap<>();
        if(!rows.isEmpty()){
            List<Object> memberArgs=new ArrayList<>(args);memberArgs.addAll(incidents.stream().map(SiemDtos.Incident::id).toList());
            String placeholders=String.join(",",Collections.nCopies(rows.size(),"?"));
            jdbc.query(cte+"SELECT group_id,id,title,channel,first_seen,last_seen,username FROM (SELECT m.group_id,m.id,m.title,m.channel,m.first_seen,m.last_seen,u.username,ROW_NUMBER() OVER (PARTITION BY m.group_id ORDER BY m.last_seen,m.id) AS member_rank FROM members m LEFT JOIN tbl_nguoi_dung u ON u.id=m.target_user_id COLLATE utf8mb4_unicode_ci WHERE m.group_id IN ("+placeholders+")) retained_members WHERE member_rank<=100 ORDER BY last_seen,id",rs->{
                String id=rs.getString("group_id");members.computeIfAbsent(id,k->new ArrayList<>()).add(new Member(rs.getString("id"),rs.getString("title"),rs.getString("channel"),rs.getTimestamp("first_seen").toLocalDateTime(),rs.getTimestamp("last_seen").toLocalDateTime()));
                if(rs.getString("username")!=null)names.put(id,rs.getString("username"));
            },memberArgs.toArray());
        }
        List<Entry> content=new ArrayList<>();
        for(int n=0;n<rows.size();n++){
            var r=rows.get(n);var incident=incidents.get(n);var summary=observed.get(incident.id());List<String> sources=new ArrayList<>();
            if(((Number)r.get("has_elk")).intValue()>0)sources.add("ELK");if(((Number)r.get("has_ai")).intValue()>0)sources.add(((Number)r.get("has_shadow")).intValue()>0?"AI · shadow":"AI");if(sources.isEmpty())sources.add("OTHER");
            content.add(new Entry(incident,summary.observed(),summary.sourceStatus(),summary.firstObservedAt(),sources,names.get(incident.id()),names.containsKey(incident.id())?"ACCOUNT_ID_LOOKUP":"UNAVAILABLE",List.of("URGENT","HIGH","MEDIUM","LOW").get(((Number)r.get("severity_rank")).intValue()),((Number)r.get("member_count")).longValue(),members.getOrDefault(incident.id(),List.of()),date(r.get("occurred_from")),date(r.get("occurred_to"))));
        }
        String next=null;
        if(more&&!rows.isEmpty()){
            cursors.entrySet().removeIf(e->e.getValue().expires.isBefore(Instant.now()));
            if(cursors.size()>=2000)cursors.remove(cursors.keySet().iterator().next());
            var last=rows.getLast();List<Object> values=Arrays.stream(keys).map(last::get).toList();next=UUID.randomUUID().toString();cursors.put(next,new Cursor(values,fingerprint,Instant.now().plusSeconds(1800)));
        }
        return new Page(content,q.page,q.size,total,(int)Math.min(Integer.MAX_VALUE,(total+q.size-1)/q.size),more,next);
    }
    private static LocalDateTime date(Object value){return value instanceof java.sql.Timestamp t?t.toLocalDateTime():(LocalDateTime)value;}
    private static <E extends Enum<E>> void validate(String value,Class<E> type){if(value!=null)try{Enum.valueOf(type,value);}catch(IllegalArgumentException e){throw new BadRequestException("Invalid queue filter.");}}
}
