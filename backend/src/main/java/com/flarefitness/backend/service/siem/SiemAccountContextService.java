package com.flarefitness.backend.service.siem;

import com.flarefitness.backend.repository.UserRepository;
import com.flarefitness.backend.exception.BadRequestException;
import java.time.LocalDateTime;
import java.util.*;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** Authenticated actors sharing an incident's IP/time window are context, never a response target. */
@Service
public class SiemAccountContextService {
    public record Account(String id,String username) { }
    public record Context(List<Account> accounts,String provenance,String sourceStatus,boolean hasMore) { }
    public record Window(String ip,LocalDateTime from,LocalDateTime to) { }
    private record Actor(String id,String ip,LocalDateTime at) { }
    private static final java.time.format.DateTimeFormatter SQL_UTC=java.time.format.DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss.SSSSSS",Locale.ROOT);
    private final JdbcTemplate jdbc;
    private final UserRepository users;
    public SiemAccountContextService(JdbcTemplate jdbc,UserRepository users){this.jdbc=jdbc;this.users=users;}
    @Transactional(readOnly=true)
    public Map<String,Context> batch(Map<String,SiemWorkspaceService.EvidenceScope> scopes) {
        if(scopes.size()>100)throw new BadRequestException("At most 100 account contexts allowed.");
        Map<String,Window> windows=new LinkedHashMap<>();Map<String,Context> result=new LinkedHashMap<>();
        Set<String> directIds=new LinkedHashSet<>();
        scopes.forEach((id,scope)->{
            result.put(id,new Context(List.of(),"NONE","NO_AUTHENTICATED_EVENT",false));
            var incident=scope.incident();
            if(!scope.fixture()&&SocDecoyLineage.RULE.equals(incident.ruleId())){directIds.add(id);return;}
            if(scope.fixture()||!"flare-web".equals(incident.serviceId())||incident.sourceIp()==null||incident.lastSeen()==null)return;
            LocalDateTime to=incident.lastSeen(),from=scope.filter().from();
            if(from.isBefore(to.minusMinutes(30)))from=to.minusMinutes(30);
            windows.put(id,new Window(incident.sourceIp(),from,to));
        });
        result.putAll(windows(windows));result.putAll(direct(directIds));return Map.copyOf(result);
    }
    private record Direct(String incident,String actor,String username,String kind) {}
    private Map<String,Context> direct(Set<String> ids) {
        if(ids.isEmpty())return Map.of();
        Map<String,Context> result=new LinkedHashMap<>();
        try {
            String placeholders=String.join(",",Collections.nCopies(ids.size(),"?"));
            var rows=jdbc.query("SELECT DISTINCT l.incident_id,e.actor_user_id,e.actor_username,e.source_identity_kind FROM siem_incident_source_events l JOIN siem_security_events e ON BINARY e.id=BINARY l.event_id WHERE l.rule_id='flare-lab-decoy-access' AND e.action='DECOY_ACCESS' AND l.incident_id IN ("+placeholders+") LIMIT 601",
                    (r,n)->new Direct(r.getString(1),r.getString(2),r.getString(3),r.getString(4)),ids.toArray());
            for(String id:ids) {
                var matched=rows.stream().filter(row->id.equals(row.incident())).toList();
                var actors=new TreeMap<String,Account>();
                for(var row:matched)if("AUTHENTICATED".equals(row.kind())&&row.actor()!=null&&row.username()!=null)
                    actors.put(row.actor(),new Account(row.actor(),row.username()));
                boolean guest=!matched.isEmpty()&&matched.stream().allMatch(row->"GUEST".equals(row.kind())&&row.actor()==null);
                result.put(id,new Context(actors.values().stream().limit(5).toList(),"DIRECT_SOURCE",rows.size()>600?"PARTIAL":!actors.isEmpty()?"AVAILABLE":guest?"GUEST":"NO_DIRECT_SOURCE",rows.size()>600||actors.size()>5));
            }
        }catch(DataAccessException unavailable){ids.forEach(id->result.put(id,new Context(List.of(),"DIRECT_SOURCE","UNAVAILABLE",false)));}
        return Map.copyOf(result);
    }
    @Transactional(readOnly=true)
    public Map<String,Context> windows(Map<String,Window> windows) {
        if(windows.size()>100)throw new BadRequestException("At most 100 account windows allowed.");
        Map<String,Context> result=new LinkedHashMap<>();
        windows.keySet().forEach(id->result.put(id,new Context(List.of(),"NONE","NO_AUTHENTICATED_EVENT",false)));
        if(windows.isEmpty())return Map.copyOf(result);
        List<String> clauses=new ArrayList<>();List<Object> parameters=new ArrayList<>();
        windows.values().forEach(window->{clauses.add("(source_ip=? AND event_timestamp>=? AND event_timestamp<=?)");
            // Operational DATETIME values are UTC clocks; avoid the legacy JDBC calendar conversion.
            parameters.add(window.ip());parameters.add(window.from().format(SQL_UTC));parameters.add(window.to().format(SQL_UTC));});
        try {
            List<Actor> actors=jdbc.query("SELECT actor_user_id,source_ip,event_timestamp FROM siem_security_events WHERE demo_label IS NULL "
                    +"AND (event_type='HTTP_REQUEST' OR (event_type='AUTH' AND action='LOGIN' AND outcome='SUCCESS')) AND ("
                    +String.join(" OR ",clauses)+") ORDER BY event_timestamp DESC,id LIMIT 5001",
                    (row,n)->new Actor(row.getString(1),row.getString(2),row.getObject(3,LocalDateTime.class)),parameters.toArray());
            boolean truncated=actors.size()>5000;if(truncated)actors=actors.subList(0,5000);
            Set<String> ids=new HashSet<>();actors.forEach(actor->{if(actor.id()!=null)ids.add(actor.id());});
            Map<String,Account> identities=new HashMap<>();
            if(!ids.isEmpty())for(var user:users.findAnalystIdentities(ids))
                if(user.getUsername()!=null)identities.put(user.getId(),new Account(user.getId(),user.getUsername()));
            for(var entry:windows.entrySet()){
                Window window=entry.getValue();TreeMap<String,Account> matched=new TreeMap<>();
                for(Actor actor:actors)if(window.ip().equals(actor.ip())&&!actor.at().isBefore(window.from())&&!actor.at().isAfter(window.to())){
                    Account identity=identities.get(actor.id());if(identity!=null)matched.put(identity.username(),identity);
                }
                result.put(entry.getKey(),new Context(matched.values().stream().limit(5).toList(),matched.isEmpty()?"NONE":"RELATED_IP_TIME",
                    truncated?"PARTIAL":matched.isEmpty()?(actors.stream().anyMatch(actor->actor.id()==null&&window.ip().equals(actor.ip())&&!actor.at().isBefore(window.from())&&!actor.at().isAfter(window.to()))?"GUEST":"NO_AUTHENTICATED_EVENT"):"AVAILABLE",truncated||matched.size()>5));
            }
        }catch(DataAccessException unavailable){windows.keySet().forEach(id->result.put(id,new Context(List.of(),"NONE","UNAVAILABLE",false)));}
        return Map.copyOf(result);
    }
}
