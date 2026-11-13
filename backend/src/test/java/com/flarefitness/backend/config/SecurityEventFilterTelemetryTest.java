package com.flarefitness.backend.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

import com.flarefitness.backend.entity.User;
import com.flarefitness.backend.entity.siem.SiemSecurityEvent;
import com.flarefitness.backend.repository.siem.SiemSecurityEventRepository;
import com.flarefitness.backend.security.CurrentUserPrincipal;
import com.flarefitness.backend.security.IpAddressResolver;
import com.flarefitness.backend.security.JwtAuthenticationFilter;
import com.flarefitness.backend.service.siem.SecurityEventService;
import com.flarefitness.backend.service.siem.SecuritySessionContext;
import java.time.Instant;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

class SecurityEventFilterTelemetryTest {
    @AfterEach void clearContext() { SecurityContextHolder.clearContext(); }

    @Test
    void storesOnlyTheVerifiedSessionContextAndServerObservedRequestFields() throws Exception {
        authenticate();
        SiemSecurityEventRepository repository = mock(SiemSecurityEventRepository.class);
        SecurityEventFilter filter = new SecurityEventFilter(
                new SecurityEventService(repository, true, true), new IpAddressResolver(""));
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/products/opaque-id");
        request.setRemoteAddr("127.0.0.1");
        request.addHeader("X-Forwarded-For", "198.51.100.99");
        request.addHeader("X-Session-Pseudonym", "forged-secret");
        var verified = SecuritySessionContext.fromVerifiedClaims("customer-1",
                "4e86ad52-994e-4e6e-a39d-6bc9df3f8537", Instant.now().minusSeconds(60)).orElseThrow();
        request.setAttribute(JwtAuthenticationFilter.SESSION_TELEMETRY_REQUEST_ATTRIBUTE, verified);
        filter.doFilter(request, new MockHttpServletResponse(), (req, res) -> { });

        ArgumentCaptor<SiemSecurityEvent> capture = ArgumentCaptor.forClass(SiemSecurityEvent.class);
        verify(repository).save(capture.capture());
        SiemSecurityEvent event = capture.getValue();
        assertThat(event.getSessionPseudonym()).isEqualTo(verified.sessionPseudonym());
        assertThat(event.getSessionIssuedAt()).isEqualTo(verified.sessionIssuedAt());
        assertThat(event.getSourceIp()).isEqualTo("127.0.0.1");
        assertThat(event.getActorUserId()).isEqualTo("customer-1");
        assertThat(event.getRouteGroup()).isEqualTo("products");
    }

    @Test
    void guestObservationsCannotForgeAnAuthenticatedAccountOrSession() throws Exception {
        SiemSecurityEventRepository repository = mock(SiemSecurityEventRepository.class);
        var request = new MockHttpServletRequest("GET", "/api/products");
        request.addHeader("X-Actor-User-Id", "customer-1");
        request.addHeader("X-Session-Pseudonym", "a".repeat(64));
        new SecurityEventFilter(new SecurityEventService(repository, true), new IpAddressResolver(""))
                .doFilter(request, new MockHttpServletResponse(), (req, res) -> { });
        var captured=ArgumentCaptor.forClass(SiemSecurityEvent.class);verify(repository).save(captured.capture());
        assertThat(captured.getValue().getActorUserId()).isNull();assertThat(captured.getValue().getSessionPseudonym()).isNull();assertThat(captured.getValue().getRouteGroup()).isEqualTo("products");
    }
    @Test void guestsDoNotRecordHealthAuthOrUnknownPaths()throws Exception {
        var repository=mock(SiemSecurityEventRepository.class);
        for(String path:java.util.List.of("/api/auth/me","/api/health","/api/unknown"))new SecurityEventFilter(new SecurityEventService(repository,true),new IpAddressResolver("")).doFilter(new MockHttpServletRequest("GET",path),new MockHttpServletResponse(),(req,res)->{});
        verifyNoInteractions(repository);
    }

    private static void authenticate() {
        User user = new User(); user.setId("customer-1"); user.setRole("CUSTOMER");
        CurrentUserPrincipal principal = new CurrentUserPrincipal(user);
        SecurityContextHolder.getContext().setAuthentication(
                new UsernamePasswordAuthenticationToken(principal, null, principal.getAuthorities()));
    }
}
