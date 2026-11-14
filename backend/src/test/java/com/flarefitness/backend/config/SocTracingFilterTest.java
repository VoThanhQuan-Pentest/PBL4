package com.flarefitness.backend.config;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;

import com.flarefitness.backend.service.siem.SocResourceReadiness;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.*;

import java.util.List;

class SocTracingFilterTest {
    @Test
    void publicContextIsNotTrustedAndCollectorFailureDoesNotFailTheRequest() throws Exception {
        var resources = mock(SocResourceReadiness.class);
        when(resources.current())
                .thenReturn(
                        new SocResourceReadiness.Readiness(
                                "READY", true, false, "fixture", null, List.of()));
        try (var filter = new FilterClose(new SocTracingFilter(true, true, "", resources))) {
            filter.value.updateReadiness();
            var request = new MockHttpServletRequest("GET", "/api/demo/decoy-admin-backup");
            request.addHeader("traceparent", "00-" + "f".repeat(32) + "-" + "e".repeat(16) + "-01");
            request.addHeader("baggage", "SECRET_SENTINEL");
            request.setQueryString("password=SECRET_SENTINEL");
            var response = new MockHttpServletResponse();
            filter.value.doFilter(
                    request,
                    response,
                    (req, res) -> ((jakarta.servlet.http.HttpServletResponse) res).setStatus(404));
            assertThat(response.getStatus()).isEqualTo(404);
            assertThat(request.getAttribute(SocTracingFilter.TRACE))
                    .asString()
                    .matches("[0-9a-f]{32}")
                    .isNotEqualTo("f".repeat(32));
            assertThat(request.getAttribute(SocTracingFilter.SPAN))
                    .asString()
                    .matches("[0-9a-f]{16}");
        }
    }

    @Test
    void disabledTracingCreatesNoTelemetryAndNeedsNoResourceProbe() throws Exception {
        var resources = mock(SocResourceReadiness.class);
        var filter = new SocTracingFilter(false, false, "", resources);
        var request = new MockHttpServletRequest("GET", "/api/auth/me");
        filter.doFilter(request, new MockHttpServletResponse(), (req, res) -> {});
        assertThat(request.getAttribute(SocTracingFilter.TRACE)).isNull();
        verifyNoInteractions(resources);
        filter.close();
    }

    record FilterClose(SocTracingFilter value) implements AutoCloseable {
        public void close() {
            value.close();
        }
    }
}
