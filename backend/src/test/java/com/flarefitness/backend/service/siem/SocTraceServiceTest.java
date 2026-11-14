package com.flarefitness.backend.service.siem;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;

import com.fasterxml.jackson.databind.*;
import com.fasterxml.jackson.databind.node.*;
import com.flarefitness.backend.exception.*;

import org.junit.jupiter.api.Test;

import java.nio.file.Path;

class SocTraceServiceTest {
    private final ObjectMapper json = new ObjectMapper();
    private final String id = "1".repeat(32);

    private ObjectNode fixture() throws Exception {
        var result = json.createObjectNode();
        var hits = result.putObject("hits").putArray("hits");
        try (var input = getClass().getResourceAsStream("/siem/otel-span-golden.json")) {
            for (var source : json.readTree(input)) hits.addObject().set("_source", source);
        }
        return result;
    }

    @Test
    void disabledInvalidAndUnconfiguredReadsNeverReachElastic() {
        var elastic = mock(SiemElasticGateway.class);
        assertThatThrownBy(() -> new SocTraceService(elastic, false, "").read(id))
                .isInstanceOf(ResourceNotFoundException.class);
        assertThatThrownBy(() -> new SocTraceService(elastic, true, "").read("../secret"))
                .isInstanceOf(BadRequestException.class);
        assertThatThrownBy(() -> new SocTraceService(elastic, true, "").read(id))
                .isInstanceOf(ServiceUnavailableException.class);
        verifyNoInteractions(elastic);
    }

    @Test
    void actualCollectorGoldenSchemaIsReadWithoutLeakingOtherAttributes() throws Exception {
        var elastic = mock(SiemElasticGateway.class);
        var fixture = fixture();
        ((ObjectNode) fixture.at("/hits/hits/0/_source/attributes"))
                .put("http.url", "SECRET_SENTINEL");
        when(elastic.traceDocuments(eq(id), any(Path.class))).thenReturn(fixture);
        var trace = new SocTraceService(elastic, true, "/private/fixture-reader.key").read(id);
        assertThat(trace.state()).isEqualTo("AVAILABLE");
        assertThat(trace.spans()).hasSize(2);
        assertThat(trace.spans())
                .extracting(SocTraceService.Span::durationNanos)
                .containsOnly(10000000L);
        assertThat(json.writeValueAsString(trace)).doesNotContain("SECRET_SENTINEL", "http.url");
    }

    @Test
    void wrongTraceIdentityIsPartialAndEmptyResultsDoNotClaimVisibility() throws Exception {
        var elastic = mock(SiemElasticGateway.class);
        var fixture = fixture();
        ((ObjectNode) fixture.at("/hits/hits/0/_source")).put("trace_id", "f".repeat(32));
        when(elastic.traceDocuments(eq(id), any(Path.class))).thenReturn(fixture);
        var service = new SocTraceService(elastic, true, "/private/fixture-reader.key");
        assertThat(service.read(id).state()).isEqualTo("PARTIAL");
        assertThat(service.read(id).spans()).hasSize(1);
        ((ArrayNode) fixture.at("/hits/hits")).removeAll();
        assertThat(service.read(id).state()).isEqualTo("NOT_RECORDED");
    }
}
