package com.flarefitness.backend.service.siem;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;
import com.flarefitness.backend.dto.siem.SiemDtos;
import com.flarefitness.backend.entity.User;
import com.flarefitness.backend.exception.BadRequestException;
import com.flarefitness.backend.security.CurrentUserPrincipal;
import java.time.*;
import java.util.*;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.testcontainers.containers.MySQLContainer;

/** List-query checks against disposable V42 MySQL. No live credentials or database. */
class SocWorkspaceQueryTest {
    static MySQLContainer<?> mysql;
    static JdbcTemplate jdbc;
    static SiemConsolidatedQueueService service;
    static SiemIncidentService workflow;
    static Authentication auth;
    @BeforeAll static void start(){
        mysql=new MySQLContainer<>("mysql:8.4").withDatabaseName("soc_workspace_test").withTmpFs(Map.of("/var/lib/mysql","rw"));mysql.start();
        Flyway.configure().dataSource(mysql.getJdbcUrl(),mysql.getUsername(),mysql.getPassword()).locations("classpath:db/migration").load().migrate();
        jdbc=new JdbcTemplate(new DriverManagerDataSource(mysql.getJdbcUrl(),mysql.getUsername(),mysql.getPassword()));
        workflow=mock(SiemIncidentService.class);var investigation=mock(SiemInvestigationService.class);
        User user=new User();user.setId("analyst");user.setUsername("analyst");user.setRole("SOC L1");
        auth=new UsernamePasswordAuthenticationToken(new CurrentUserPrincipal(user),null,List.of());
        when(workflow.includeAssignedAnalysts(any())).thenAnswer(call->call.getArgument(0));
        when(workflow.capabilities(auth)).thenReturn(new SiemDtos.Capabilities("ROLE_SOC_L1",List.of(),false,false));
        when(workflow.incidentProjections(anyList())).thenAnswer(call->{List<String> ids=call.getArgument(0);return ids.stream().map(SocWorkspaceQueryTest::incident).toList();});
        when(investigation.queue(anyList(),eq(true))).thenAnswer(call->{List<SiemDtos.Incident> list=call.getArgument(0);return list.stream().map(i->new SiemInvestigationService.QueueEntry(i,Map.of(),"NO_DETECTION_LOG",null)).toList();});
        service=new SiemConsolidatedQueueService(jdbc,workflow,investigation);
    }
    @AfterAll static void stop(){if(mysql!=null)mysql.stop();}
    @BeforeEach void clear(){
        for(String table:List.of("siem_postlogin_decisions","sensitive_action_confirmations","siem_shadow_assessments","siem_auth_finding_events","siem_auth_findings","siem_evidence_refs","siem_alert_refs","siem_signature_requests","siem_recurrence_episodes","siem_security_events","siem_incident_history","siem_incident_notes","siem_incidents","siem_ip_blocks"))jdbc.update("DELETE FROM "+table);
    }
    static SiemDtos.Incident incident(String id){
        var at=LocalDateTime.of(2024,1,1,12,0);
        return new SiemDtos.Incident(id,id,"web","rule","192.0.2.1",at,"MEDIUM",50,
            com.flarefitness.backend.entity.siem.IncidentSeverity.MEDIUM,com.flarefitness.backend.entity.siem.IncidentClassification.INVESTIGATE,"fixture",false,
            com.flarefitness.backend.entity.siem.IncidentStatus.NEW,com.flarefitness.backend.entity.siem.IncidentConclusion.UNREVIEWED,null,false,1,1,at,at,at,0,
            com.flarefitness.backend.entity.siem.IncidentQueueTier.L1,com.flarefitness.backend.entity.siem.IncidentOrigin.UEBA,"target","model");
    }
    static void seed(String id,String origin,String tier,String severity){
        jdbc.update("INSERT INTO siem_incidents(id,grouping_key,service_id,source_ip,title,source_severity,score,severity,classification,classification_reason,status,conclusion,bucket_start,first_seen,last_seen,updated_at,ngay_tao,queue_tier,origin,target_user_id,detector_model_version,version) VALUES (?,?,'web','192.0.2.1',?,'MEDIUM',50,?,'INVESTIGATE','fixture','NEW','UNREVIEWED','2024-01-01 12:00:00','2024-01-01 12:00:00','2024-01-01 12:05:00','2024-01-01 12:05:00','2024-01-01 12:00:00',?,?,'target',?,0)",id,id,id,severity,tier,origin,origin.equals("UEBA")?"model":null);
    }
    static void modelEvidence(String incident,String event){
        String challenge=UUID.randomUUID().toString(),decision=UUID.randomUUID().toString();
        jdbc.update("INSERT INTO sensitive_action_confirmations(id,user_id,session_pseudonym,auth_version,contact_email,contact_verified_at,operation,state,created_at,expires_at,version,observed_attempt_id) VALUES (?,'target',?,0,'fixture@example.invalid',UTC_TIMESTAMP(6),'PASSWORD_CHANGE','PENDING',UTC_TIMESTAMP(6),UTC_TIMESTAMP(6),0,?)",challenge,"a".repeat(64),event);
        jdbc.update("INSERT INTO siem_postlogin_decisions(id,request_id,challenge_id,user_id,session_pseudonym,auth_version,operation,snapshot_id,mode,decision,raw_score,model_version,policy_id,policy_version,reasons_json,ip_evidence_json,feature_snapshot_json,baseline_established,trusted_window_count,hold_key,outcome,incident_id,as_of,created_at,updated_at) VALUES (?,?,?,'target',?,0,'PASSWORD_CHANGE','snapshot','OBSERVE','STEP_UP',0.9,'model','policy',1,'[]','{}','{}',1,30,?,'COMMITTED',?,'2024-01-01 12:05:00','2024-01-01 12:05:00','2024-01-01 12:05:00')",decision,UUID.randomUUID().toString(),challenge,"a".repeat(64),"b".repeat(64),incident);
    }
    static void ruleEvidence(String incident,String... events){
        jdbc.update("INSERT INTO siem_auth_findings(id,grouping_hash,rule_id,policy_version,first_seen,last_seen,incident_id,severity,evidence_count) VALUES (?,?, 'AUTH_LOGIN_SENSITIVE_CHAIN',1,'2024-01-01 12:00:00','2024-01-01 12:05:00',?,'HIGH',?)","finding-"+incident,"0".repeat(64),incident,events.length);
        for(String event:events)jdbc.update("INSERT INTO siem_auth_finding_events(finding_id,event_id,request_id) VALUES (?,?,?)","finding-"+incident,event,UUID.randomUUID().toString());
    }
    static void linked(){seed("ai","UEBA","L1","MEDIUM");seed("elk","CORRELATION","L1","URGENT");modelEvidence("ai","attempt");ruleEvidence("elk","attempt");}
    static SiemConsolidatedQueueService.Query query(int page,int size,SiemConsolidatedQueueService.Source source){return new SiemConsolidatedQueueService.Query(page,size,null,null,null,null,"ALL","LATEST",LocalDateTime.of(2020,1,1,0,0),LocalDateTime.of(2025,1,1,0,0),false,source);}
    @Test void groupsBeforeCountingWithoutWritingDataOrRequiringNewSchema(){
        linked();var page=service.list(query(0,50,SiemConsolidatedQueueService.Source.ELK_AI),null,auth);
        assertThat(page.totalElements()).isEqualTo(1);var row=page.content().getFirst();assertThat(row.memberCount()).isEqualTo(2);assertThat(row.effectiveSeverity()).isEqualTo("URGENT");assertThat(row.sources()).containsExactly("ELK","AI");
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM siem_incidents",Long.class)).isEqualTo(2);
        assertThat(jdbc.queryForObject("SELECT MAX(CAST(version AS UNSIGNED)) FROM flyway_schema_history WHERE success=1",Long.class)).isEqualTo(42);
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name IN ('siem_incident_links','siem_incident_evidence_keys','siem_incident_evidence_index')",Long.class)).isZero();
    }
    @Test void sourceFiltersAndRoleRemainIndependent(){
        linked();seed("l2","UEBA","L2","HIGH");
        assertThat(service.list(query(0,50,SiemConsolidatedQueueService.Source.AI),null,auth).totalElements()).isEqualTo(1);
        assertThat(service.list(query(0,50,SiemConsolidatedQueueService.Source.ELK),null,auth).content().getFirst().incident().id()).isEqualTo("elk");
    }
    @Test void handledOrNotedCasesStaySeparate(){
        linked();jdbc.update("UPDATE siem_incidents SET assignee_user_id='analyst',status='IN_PROGRESS' WHERE id='elk'");
        assertThat(service.list(query(0,50,SiemConsolidatedQueueService.Source.ALL),null,auth).totalElements()).isEqualTo(2);
        jdbc.update("UPDATE siem_incidents SET assignee_user_id=NULL,status='NEW' WHERE id='elk'");jdbc.update("INSERT INTO siem_incident_notes(id,incident_id,author_user_id,content,ngay_tao) VALUES ('note','elk','analyst','Investigation started',UTC_TIMESTAMP(6))");
        assertThat(service.list(query(0,50,SiemConsolidatedQueueService.Source.ALL),null,auth).totalElements()).isEqualTo(2);
    }
    @Test void sameIpAndTimeWithoutReferencesDoNotProveDuplicates(){
        seed("ai","UEBA","L1","MEDIUM");seed("elk","ELASTIC","L1","HIGH");
        assertThat(service.list(query(0,50,SiemConsolidatedQueueService.Source.ALL),null,auth).totalElements()).isEqualTo(2);
    }
    @Test void partialOverlapAndDifferentAccountsStaySeparate(){
        linked();jdbc.update("INSERT INTO siem_auth_finding_events VALUES ('finding-elk','other',?)",UUID.randomUUID().toString());
        assertThat(service.list(query(0,50,SiemConsolidatedQueueService.Source.ALL),null,auth).totalElements()).isEqualTo(2);
        jdbc.update("DELETE FROM siem_auth_finding_events WHERE event_id='other'");jdbc.update("UPDATE siem_incidents SET target_user_id='different' WHERE id='elk'");
        assertThat(service.list(query(0,50,SiemConsolidatedQueueService.Source.ALL),null,auth).totalElements()).isEqualTo(2);
    }
    @Test void pageCursorIsBoundToFiltersAndUsesStableOrdering(){
        for(String id:List.of("a","b","c"))seed(id,"ELASTIC","L1","LOW");
        var first=service.list(query(0,1,SiemConsolidatedQueueService.Source.ALL),null,auth);var second=service.list(query(1,1,SiemConsolidatedQueueService.Source.ALL),first.nextCursor(),auth);
        assertThat(first.totalElements()).isEqualTo(3);assertThat(first.content().getFirst().incident().id()).isNotEqualTo(second.content().getFirst().incident().id());
        assertThatThrownBy(()->service.list(query(1,1,SiemConsolidatedQueueService.Source.AI),first.nextCursor(),auth)).isInstanceOf(BadRequestException.class);
    }
    @Test void yearsOfHistoryAreAllowedAndFutureDatesAreRejected(){
        var clock=Clock.fixed(Instant.parse("2026-11-09T10:00:00Z"),ZoneOffset.UTC);
        assertThatCode(()->HistoricalRange.validate(LocalDateTime.of(2020,1,1,0,0),LocalDateTime.of(2026,11,9,10,0),clock)).doesNotThrowAnyException();
        assertThatThrownBy(()->HistoricalRange.validate(LocalDateTime.of(2020,1,1,0,0),LocalDateTime.of(2026,11,10,0,0),clock)).isInstanceOf(BadRequestException.class);
    }
    @Test void journeyUsesExistingEventsWithBoundedPages(){
        seed("ai","UEBA","L1","MEDIUM");var workspace=mock(SiemWorkspaceService.class);var item=incident("ai");
        when(workspace.scope(anyString(),eq(100))).thenReturn(new SiemWorkspaceService.EvidenceScope(item,new SiemEvidenceService.Filter(item.firstSeen().minusMinutes(5),item.lastSeen().plusMinutes(5),null,null,null,"target",100),Set.of(),Set.of("event-000"),false));
        var read=new SiemWorkspaceReadService(jdbc,workflow,workspace,mock(SiemPreventionService.class),new com.fasterxml.jackson.databind.ObjectMapper().findAndRegisterModules());
        for(int i=0;i<105;i++)jdbc.update("INSERT INTO siem_security_events(id,event_timestamp,actor_user_id,event_type,action,outcome,route_group,ngay_tao) VALUES (?,?,'target','HTTP_REQUEST','GET','SUCCESS','products',?)",String.format("event-%03d",i),item.firstSeen().plusNanos(i*1000000L),item.firstSeen());
        var first=read.journey("ai",null,auth);assertThat((List<?>)first.get("entries")).hasSize(100);
        var next=read.journey("ai",(String)first.get("next_cursor"),auth);assertThat((List<?>)next.get("entries")).hasSize(5);
        assertThatThrownBy(()->read.journey("other",(String)first.get("next_cursor"),auth)).isInstanceOf(BadRequestException.class);
    }
    @Test void ruleBlocksAreNeverRelabelledAsAi(){
        var prevention=new SiemPreventionService(jdbc,new com.fasterxml.jackson.databind.ObjectMapper(),null,null,null,null,false);
        for(String source:List.of("MANUAL","SIGNATURE","SCAN","HTTP_FLOOD","AI"))jdbc.update("INSERT INTO siem_ip_blocks(id,ip_address,reason,source_type,created_by_user_id,started_at,expires_at,version) VALUES (?,'8.8.8.8','fixture',?,?,'2024-01-01 12:00:00','2024-01-01 13:00:00',0)","block-"+source,source,source.equals("MANUAL")?"analyst":null);
        var from=LocalDateTime.of(2020,1,1,0,0);var to=LocalDateTime.of(2025,1,1,0,0);
        assertThat(prevention.ipBlocks(0,50,"SOC",from,to,auth).totalElements()).isEqualTo(1);assertThat(prevention.ipBlocks(0,50,"RULE",from,to,auth).totalElements()).isEqualTo(3);assertThat(prevention.ipBlocks(0,50,"AI",from,to,auth).totalElements()).isZero();
    }
    @Test void shadowIsLabelledAsAnalysisOnly(){
        seed("elk","CORRELATION","L1","HIGH");jdbc.update("INSERT INTO siem_shadow_assessments(id,snapshot_id,user_id,incident_id,model_manifest_sha256,feature_schema_version,status,recommendation,raw_score,features_json,coverage_json,as_of,created_at,updated_at) VALUES ('shadow','snapshot','target','elk',?,7,'SCORED','REVIEW',0.9,'{}','{}','2024-01-01 12:05:00',UTC_TIMESTAMP(6),UTC_TIMESTAMP(6))","0".repeat(64));
        assertThat(service.list(query(0,50,SiemConsolidatedQueueService.Source.AI),null,auth).content().getFirst().sources()).containsExactly("ELK","AI · shadow");
    }
    @Test void nginxDocumentAndValidatedAttemptShareOnlyTheirExactRequestIdentity(){
        seed("ai","UEBA","L1","MEDIUM");seed("elk","ELASTIC","L1","HIGH");modelEvidence("ai","attempt");String trace="c".repeat(32);
        jdbc.update("INSERT INTO siem_security_events(id,event_timestamp,actor_user_id,trace_id,event_type,action,outcome,ngay_tao) VALUES ('attempt','2024-01-01 12:04:00','target',?,'SENSITIVE_ACTION_ATTEMPT','PASSWORD_CHANGE','ATTEMPT','2024-01-01 12:04:00')",trace);
        jdbc.update("INSERT INTO siem_evidence_refs(incident_id,elastic_index,elastic_id,created_at) VALUES ('elk','logs-nginx.access-lab',?,UTC_TIMESTAMP(6))",trace);
        assertThat(service.list(query(0,50,SiemConsolidatedQueueService.Source.ALL),null,auth).totalElements()).isEqualTo(1);
    }
    @Test void catalogueMatchesDeclaredConfiguration() throws Exception {
        try(var input=getClass().getResourceAsStream("/soc-rules-catalog.json")){
            var catalogue=new com.fasterxml.jackson.databind.ObjectMapper().readTree(input);
            for(var entry:catalogue.path("entries")){
                var file=java.nio.file.Path.of("..").resolve(entry.path("source").asText());var hash=HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(java.nio.file.Files.readAllBytes(file)));
                assertThat(entry.path("source_sha256").asText()).isEqualTo(hash);
            }
        }
    }
}
