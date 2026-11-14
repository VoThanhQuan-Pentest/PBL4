package com.flarefitness.backend.controller;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import com.flarefitness.backend.security.IpAddressResolver;
import com.flarefitness.backend.service.siem.SecurityEventService;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

class SocDemoDecoyControllerTest {
    @Test
    void disabledEndpointIsInertAndNeverExposesInput() {
        var events = mock(SecurityEventService.class);
        var ips = mock(IpAddressResolver.class);
        var request = new MockHttpServletRequest("GET", "/api/demo/decoy-admin-backup");
        request.setQueryString("password=must-not-echo");
        var response = new SocDemoDecoyController(events, ips, false).decoy(request);
        assertEquals(404, response.getStatusCode().value());
        assertEquals("Not found\n", response.getBody());
        assertEquals("no-store", response.getHeaders().getCacheControl());
        verifyNoInteractions(events, ips);
    }

    @Test
    void enabledEndpointRequiresDurableRecorderAndRecordsOnlyFixedAction() {
        var events = mock(SecurityEventService.class);
        var ips = mock(IpAddressResolver.class);
        assertThrows(
                IllegalStateException.class, () -> new SocDemoDecoyController(events, ips, true));
        when(events.isEnabled()).thenReturn(true);
        var request = new MockHttpServletRequest("GET", "/api/demo/decoy-admin-backup");
        when(ips.resolve(request)).thenReturn("203.0.113.8");
        var response = new SocDemoDecoyController(events, ips, true).decoy(request);
        assertEquals(404, response.getStatusCode().value());
        verify(events).recordDecoy("203.0.113.8", null);
    }
}
