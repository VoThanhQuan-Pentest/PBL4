package com.flarefitness.backend.service.siem;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;
import static org.mockito.ArgumentMatchers.*;
import com.flarefitness.backend.dto.siem.SiemDtos;
import com.flarefitness.backend.repository.UserRepository;
import java.sql.*;
import java.time.*;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.*;
import org.springframework.dao.DataAccessResourceFailureException;

class SiemAccountContextServiceTest {
    final JdbcTemplate jdbc=mock(JdbcTemplate.class);
    final UserRepository users=mock(UserRepository.class);
    final SiemAccountContextService service=new SiemAccountContextService(jdbc,users);
    final LocalDateTime at=LocalDateTime.of(2026,11,13,7,52);
    record Row(String actor,String ip,LocalDateTime time) { }
    SiemWorkspaceService.EvidenceScope scope(String ip,boolean fixture){
        var incident=mock(SiemDtos.Incident.class);when(incident.serviceId()).thenReturn("flare-web");when(incident.sourceIp()).thenReturn(ip);when(incident.lastSeen()).thenReturn(at);
        return new SiemWorkspaceService.EvidenceScope(incident,new SiemEvidenceService.Filter(at.minusMinutes(5),at,null,null,ip,null,50),Set.of(),Set.of(),fixture);
    }
    @SuppressWarnings({"rawtypes","unchecked"})
    void rows(Row... rows){
        when(jdbc.query(anyString(),any(RowMapper.class),any(Object[].class))).thenAnswer(call->{
            RowMapper mapper=call.getArgument(1);List<Object> output=new ArrayList<>();
            for(Row row:rows){ResultSet r=mock(ResultSet.class);when(r.getString(1)).thenReturn(row.actor());when(r.getString(2)).thenReturn(row.ip());when(r.getTimestamp(3)).thenReturn(Timestamp.valueOf(row.time().minusHours(7)));when(r.getObject(3,LocalDateTime.class)).thenReturn(row.time());output.add(mapper.mapRow(r,output.size()));}
            return output;
        });
    }
    UserRepository.AnalystIdentity identity(String id,String username){var user=mock(UserRepository.AnalystIdentity.class);when(user.getId()).thenReturn(id);when(user.getUsername()).thenReturn(username);return user;}
    @Test void sharedNatReturnsMultipleAuthenticatedAccountsWithoutSelectingAnAttackOwner(){
        rows(new Row("one","171.254.189.82",at.minusSeconds(10)),new Row("two","171.254.189.82",at.minusSeconds(20)),
            new Row("other","171.254.189.83",at.minusSeconds(10)),new Row("late","171.254.189.82",at.plusSeconds(1)));
        var identities=List.of(identity("one","ai_demo01"),identity("two","ai_demo02"),identity("other","other_user"),identity("late","late_user"));
        when(users.findAnalystIdentities(anySet())).thenReturn(identities);
        var result=service.batch(Map.of("case",scope("171.254.189.82",false))).get("case");
        assertThat(result.accounts()).extracting(SiemAccountContextService.Account::username).containsExactly("ai_demo01","ai_demo02");
        assertThat(result.provenance()).isEqualTo("RELATED_IP_TIME");assertThat(result.hasMore()).isFalse();
    }
    @Test void noAuthenticatedActorIsNotAnAssertionThatTheRequestWasAnonymous(){
        rows(new Row(null,"171.254.189.82",at));
        var result=service.batch(Map.of("case",scope("171.254.189.82",false))).get("case");
        assertThat(result.accounts()).isEmpty();assertThat(result.sourceStatus()).isEqualTo("NO_AUTHENTICATED_EVENT");verifyNoInteractions(users);
        var parameters=org.mockito.ArgumentCaptor.forClass(Object[].class);
        verify(jdbc).query(contains("actor_user_id IS NOT NULL"),any(RowMapper.class),parameters.capture());
        assertThat(parameters.getValue()).containsExactly("171.254.189.82","2026-11-13 07:47:00.000000","2026-11-13 07:52:00.000000");
    }
    @Test void fixturesNeverBorrowRealIdentitiesAndUnavailableDataRemainsUnknown(){
        assertThat(service.batch(Map.of("fixture",scope("171.254.189.82",true))).get("fixture").accounts()).isEmpty();verifyNoInteractions(jdbc,users);
        when(jdbc.query(anyString(),any(RowMapper.class),any(Object[].class))).thenThrow(new DataAccessResourceFailureException("offline"));
        var result=service.batch(Map.of("case",scope("171.254.189.82",false))).get("case");
        assertThat(result.sourceStatus()).isEqualTo("UNAVAILABLE");assertThat(result.accounts()).isEmpty();
    }
}
