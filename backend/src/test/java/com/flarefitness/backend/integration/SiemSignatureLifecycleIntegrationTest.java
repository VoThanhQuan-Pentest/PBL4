package com.flarefitness.backend.integration;
import static org.assertj.core.api.Assertions.*;
import com.flarefitness.backend.service.siem.SiemPreventionService;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import java.time.*;
import java.util.*;
@SpringBootTest
class SiemSignatureLifecycleIntegrationTest extends ContainerizedIntegrationTest {
    @Autowired SiemPreventionService prevention;
    @Autowired JdbcTemplate jdbc;
    @Test void oldSignaturesAreRemovedFromPolicyWithoutDeletingTheirAuditRecords() throws Exception {
        String id="sig-"+UUID.randomUUID();var at=LocalDateTime.now(ZoneOffset.UTC);
        jdbc.update("INSERT INTO siem_attack_signatures (id,kind,match_value,severity,status,action,created_by_user_id,created_at,updated_at) VALUES (?,'PATH_EXACT','/bad','HIGH','ACTIVE','BLOCK','archive',?,?)",id,at,at);
        String json=new ObjectMapper().writeValueAsString(Map.of("schema_version",2,"signatures",List.of(Map.of("id",id)),"blocks",List.of()));
        jdbc.update("INSERT INTO siem_prevention_policies (checksum,policy_json,published_at) VALUES (?,?,?)","0".repeat(64),json,at);
        var policy=prevention.activePolicy();assertThat(new ObjectMapper().readTree(policy.get("policy_json").toString()).path("signatures").size()).isZero();
        prevention.acknowledge(((Number)policy.get("version")).longValue(),policy.get("checksum").toString());
        assertThat(jdbc.queryForObject("SELECT status FROM siem_attack_signatures WHERE id=?",String.class,id)).isEqualTo("DISABLED");
    }
}
