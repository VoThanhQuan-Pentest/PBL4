package com.flarefitness.backend.service.siem;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;
import com.flarefitness.backend.dto.siem.SiemDtos;
import com.flarefitness.backend.entity.siem.IncidentOrigin;
import java.time.LocalDateTime;
import java.util.*;
import org.junit.jupiter.api.Test;

class SiemTargetContextServiceTest {
    private final SiemTargetContextService service=new SiemTargetContextService("https://app.flarefitness.site");
    private SiemDtos.Incident incident(){var i=mock(SiemDtos.Incident.class);when(i.serviceId()).thenReturn("flare-web");return i;}
    private SiemEvidenceService.Aggregate evidence(String status,String... values){
        return new SiemEvidenceService.Aggregate(Map.of("server.ip",new SiemEvidenceService.ValueGroup(
            Arrays.stream(values).map(v->new SiemEvidenceService.ObservedValue(v,"logs-nginx.access-lab","event")).toList(),false)),status);
    }
    @Test void separatesDirectRelatedAndConfiguredTargetsWithoutPickingAnArbitraryAddress(){
        var direct=service.resolve(incident(),evidence("AVAILABLE","10.0.0.1","10.0.0.2"),evidence("AVAILABLE","10.0.0.3"));
        assertThat(direct.provenance()).isEqualTo("DIRECT");assertThat(direct.addresses()).containsExactly("10.0.0.1","10.0.0.2");
        assertThat(service.resolve(incident(),evidence("PARTIAL","10.0.0.1"),evidence("AVAILABLE","10.0.0.3")).provenance()).isEqualTo("RELATED");
        var configured=service.resolve(incident(),null,null);assertThat(configured.provenance()).isEqualTo("CONFIGURED");
        assertThat(configured.addresses()).containsExactly("app.flarefitness.site");assertThat(configured.evidenceRefs()).isEmpty();
        var unknown=incident();when(unknown.serviceId()).thenReturn("other-service");
        assertThat(service.resolve(unknown,null,null).addresses()).isEmpty();
        assertThatThrownBy(()->new SiemTargetContextService("https://user:password@example.test")).isInstanceOf(IllegalArgumentException.class);
    }
    @Test void relatedThresholdContextIsBoundToServiceIpTimeAndRuleCondition(){
        var i=incident();var at=LocalDateTime.of(2026,11,13,5,0);
        when(i.origin()).thenReturn(IncidentOrigin.ELASTIC);when(i.ruleId()).thenReturn("flare-lab-web-scan-404");
        when(i.sourceIp()).thenReturn("203.0.113.10");when(i.firstSeen()).thenReturn(at);when(i.lastSeen()).thenReturn(at);
        var scope=new SiemWorkspaceService.EvidenceScope(i,new SiemEvidenceService.Filter(at.minusMinutes(5),at.plusMinutes(5),null,null,i.sourceIp(),null,50),Set.of(),Set.of(),false);
        String query=new com.fasterxml.jackson.databind.ObjectMapper().valueToTree(SiemEvidenceService.relatedQuery(scope)).toString();
        assertThat(query).contains("service.id","flare-web","203.0.113.10","nginx.access","403","404","04:58:00Z").doesNotContain("05:05:00");
        when(i.ruleId()).thenReturn("unrecognized");assertThat(SiemEvidenceService.relatedQuery(scope)).isNull();
    }
}
