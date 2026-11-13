package com.flarefitness.backend.service.siem;
import static org.assertj.core.api.Assertions.*;
import com.flarefitness.backend.integration.ContainerizedIntegrationTest;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import java.time.*;
import java.util.*;
@SpringBootTest
class SiemRecurrenceIntegrationTest extends ContainerizedIntegrationTest {
    @Autowired SiemPreventionEventIngestionService ingestion;
    @Autowired JdbcTemplate jdbc;
    @Test void retiredSignatureEventsNeverCreateRecurrenceStrikesOrIpBans() {
        String ip="64.6.64.6";var now=LocalDateTime.now(ZoneOffset.UTC);
        for(int n=0;n<4;n++){String id=UUID.randomUUID().toString().replace("-","");ingestion.ingest(List.of(new SiemElasticGateway.PreventionEvent(id,id,ip,n==3?"AUTO_BLOCK":"SIGNATURE_MATCH","sig-archive",1,"DENY",1,now)));}
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM siem_recurrence_episodes WHERE ip_address=?",Long.class,ip)).isZero();
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM siem_ip_blocks WHERE ip_address=?",Long.class,ip)).isZero();
    }
}
