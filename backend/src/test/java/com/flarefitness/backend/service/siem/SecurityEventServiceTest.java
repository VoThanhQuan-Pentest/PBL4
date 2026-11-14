package com.flarefitness.backend.service.siem;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

import com.flarefitness.backend.entity.siem.SiemSecurityEvent;
import com.flarefitness.backend.repository.siem.SiemSecurityEventRepository;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.Mockito;

class SecurityEventServiceTest {
    @org.junit.jupiter.api.AfterEach
    void clearRequestState() {
        org.springframework.security.core.context.SecurityContextHolder.clearContext();
        org.springframework.web.context.request.RequestContextHolder.resetRequestAttributes();
    }

    @Test
    void decoyGuestNeverInventsAnAccountOrSessionFromAnIp() {
        var repository = Mockito.mock(SiemSecurityEventRepository.class);
        new SecurityEventService(repository, true).recordDecoy("203.0.113.7", "Chrome/123");
        var saved = ArgumentCaptor.forClass(SiemSecurityEvent.class);
        verify(repository).saveAndFlush(saved.capture());
        assertThat(saved.getValue().getAction()).isEqualTo("DECOY_ACCESS");
        assertThat(saved.getValue().getSourceIdentityKind()).isEqualTo("GUEST");
        assertThat(saved.getValue().getActorUserId()).isNull();
        assertThat(saved.getValue().getSourceSessionId()).isNull();
    }

    @Test
    void decoyUsesOnlyTheAcceptedPrincipalAndOpaqueRegistryId() {
        var repository = Mockito.mock(SiemSecurityEventRepository.class);
        var registry = Mockito.mock(com.flarefitness.backend.security.AuthSessionRegistry.class);
        var service = new SecurityEventService(repository, true);
        org.springframework.test.util.ReflectionTestUtils.setField(service,"sessionRegistry",registry);
        var user = new com.flarefitness.backend.entity.User();
        user.setId("customer-a"); user.setUsername("fixture_a"); user.setRole("CUSTOMER");
        var principal = new com.flarefitness.backend.security.CurrentUserPrincipal(user);
        org.springframework.security.core.context.SecurityContextHolder.getContext().setAuthentication(
                new org.springframework.security.authentication.UsernamePasswordAuthenticationToken(principal,null,principal.getAuthorities()));
        var request = new org.springframework.mock.web.MockHttpServletRequest();
        request.setAttribute(com.flarefitness.backend.security.JwtAuthenticationFilter.CURRENT_TOKEN_REQUEST_ATTRIBUTE,"verified-token");
        org.springframework.web.context.request.RequestContextHolder.setRequestAttributes(
                new org.springframework.web.context.request.ServletRequestAttributes(request));
        Mockito.when(registry.acceptedSessionId("verified-token","customer-a")).thenReturn("session-a1");
        service.recordDecoy("203.0.113.7", null);
        var saved = ArgumentCaptor.forClass(SiemSecurityEvent.class);
        verify(repository).saveAndFlush(saved.capture());
        assertThat(saved.getValue().getActorUserId()).isEqualTo("customer-a");
        assertThat(saved.getValue().getSourceSessionId()).isEqualTo("session-a1");
        assertThat(saved.getValue().getSourceIdentityKind()).isEqualTo("AUTHENTICATED");
    }
    @Test
    void usesServerActorAndAllowlistedRouteRatherThanRawRequestData() {
        SiemSecurityEventRepository repository = Mockito.mock(SiemSecurityEventRepository.class);
        SecurityEventService service = new SecurityEventService(repository, true);

        service.recordCustomerRequest("customer-1", "127.0.0.1", "GET",
                "/api/admin/users", 403, "<script>Chrome/123 fake</script>");

        ArgumentCaptor<SiemSecurityEvent> saved = ArgumentCaptor.forClass(SiemSecurityEvent.class);
        verify(repository).save(saved.capture());
        assertThat(saved.getValue().getActorUserId()).isEqualTo("customer-1");
        assertThat(saved.getValue().getTargetUserId()).isNull();
        assertThat(saved.getValue().getRouteGroup()).isEqualTo("admin");
        assertThat(saved.getValue().getHttpStatus()).isEqualTo(403);
        assertThat(saved.getValue().getUserAgentFamily()).isEqualTo("CHROMIUM");
    }

    @Test
    void routeNormalizerRejectsQueryAndFragmentRatherThanPersistingThem() {
        assertThatThrownBy(() -> SecurityEventNormalizer.routeGroup("/api/admin/users?token=do-not-store"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> SecurityEventNormalizer.routeGroup("/api/admin/users#fragment"))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void failedLoginMarksKnownTargetWithoutAttributingActor() {
        SiemSecurityEventRepository repository = Mockito.mock(SiemSecurityEventRepository.class);
        SecurityEventService service = new SecurityEventService(repository, true);

        service.recordAuth("LOGIN", "FAILURE", null, "target-1", "127.0.0.1", "Mozilla Firefox/145.0");

        ArgumentCaptor<SiemSecurityEvent> saved = ArgumentCaptor.forClass(SiemSecurityEvent.class);
        verify(repository).save(saved.capture());
        assertThat(saved.getValue().getActorUserId()).isNull();
        assertThat(saved.getValue().getTargetUserId()).isEqualTo("target-1");
        assertThat(saved.getValue().getUserAgentFamily()).isEqualTo("FIREFOX");
    }

    @Test
    void disabledFeatureDoesNotPersistEvents() {
        SiemSecurityEventRepository repository = Mockito.mock(SiemSecurityEventRepository.class);
        new SecurityEventService(repository, false).recordCustomerRequest("user-1", "127.0.0.1",
                "GET", "/api/orders/me", 200, null);
        verifyNoInteractions(repository);
    }
}
