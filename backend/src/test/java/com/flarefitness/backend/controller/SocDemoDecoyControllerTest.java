package com.flarefitness.backend.controller;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import com.flarefitness.backend.security.IpAddressResolver;
import com.flarefitness.backend.service.siem.SecurityEventService;
import com.flarefitness.backend.service.siem.SocDecoy;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

class SocDemoDecoyControllerTest {
    @Test
    void disabledEndpointIsInertAndNeverExposesInput() {
        var events = mock(SecurityEventService.class);
        var ips = mock(IpAddressResolver.class);
        var request = new MockHttpServletRequest("GET", "/api/demo/decoy-admin-backup");
        request.setQueryString("password=must-not-echo");
        request.addHeader("Accept", "text/html");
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
        verify(events).recordDecoy("203.0.113.8", null, SocDecoy.ADMIN_BACKUP);
    }
    @Test
    void browserGetsSyntheticConsoleWhileNonHtmlClientsKeepTheTextResponse() {
        var events = mock(SecurityEventService.class);
        var ips = mock(IpAddressResolver.class);
        when(events.isEnabled()).thenReturn(true);
        var controller = new SocDemoDecoyController(events, ips, true);
        var request = new MockHttpServletRequest("GET", "/api/demo/decoy-internal-export");
        request.addHeader("Accept", "text/html,application/xhtml+xml,*/*;q=0.8");
        request.setQueryString("fixture-input=must-not-echo");
        when(ips.resolve(request)).thenReturn("203.0.113.8");
        var browser = controller.decoy(request);
        assertEquals(404, browser.getStatusCode().value());
        assertEquals("text/html;charset=UTF-8", browser.getHeaders().getContentType().toString());
        assertEquals("no-store", browser.getHeaders().getCacheControl());
        assertEquals(java.util.List.of("Accept"), browser.getHeaders().getVary());
        assertTrue(browser.getBody().contains("data-initial-view=\"INTERNAL_EXPORT\""));
        assertFalse(browser.getBody().contains("must-not-echo"));
        verify(events).recordDecoy("203.0.113.8", null, SocDecoy.INTERNAL_EXPORT);

        for (String accept : java.util.List.of("*/*", "application/json", "text/html;q=0", "invalid")) {
            var probe = new MockHttpServletRequest("GET", request.getRequestURI());
            probe.addHeader("Accept", accept);
            var response = controller.decoy(probe);
            assertEquals(404, response.getStatusCode().value());
            assertEquals("Not found\n", response.getBody());
        }
    }

    @Test
    void eachFixedGetRecordsItsOwnIdAndHeadCannotRecord() {
        String[] paths = SocDecoy.paths();
        assertEquals(3, paths.length);
        for (String path : paths) {
            var events = mock(SecurityEventService.class);
            var ips = mock(IpAddressResolver.class);
            when(events.isEnabled()).thenReturn(true);
            var controller = new SocDemoDecoyController(events, ips, true);
            var get = new MockHttpServletRequest("GET", path);
            when(ips.resolve(get)).thenReturn("203.0.113.8");
            assertEquals(404, controller.decoy(get).getStatusCode().value());
            assertEquals(404, controller.decoy(new MockHttpServletRequest("HEAD", path)).getStatusCode().value());
            verify(events).recordDecoy("203.0.113.8", null, SocDecoy.at(path));
            verify(events).isEnabled();
            verifyNoMoreInteractions(events);
        }
    }
}
