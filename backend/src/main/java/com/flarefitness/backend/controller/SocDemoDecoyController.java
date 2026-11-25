package com.flarefitness.backend.controller;

import com.flarefitness.backend.security.IpAddressResolver;
import com.flarefitness.backend.service.siem.SecurityEventService;
import com.flarefitness.backend.service.siem.SocDecoy;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.io.ClassPathResource;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.InvalidMediaTypeException;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.Collections;

/** Fixed decoy routes with the same 404 contract for both text probes and browser visits. */
@RestController
public class SocDemoDecoyController {
    private final SecurityEventService events;
    private final IpAddressResolver ips;
    private final String consolePage;
    private final Clock clock = Clock.systemUTC();
    private long window = -1;
    private int observations;

    public SocDemoDecoyController(
            SecurityEventService events,
            IpAddressResolver ips,
            @Value("${soc.demo.decoy-enabled:false}") boolean enabled) {
        if (enabled && !events.isEnabled())
            throw new IllegalStateException("Decoy requires durable security events.");
        this.events = events;
        this.ips = ips;
        this.consolePage = enabled ? loadConsolePage() : null;
    }

    private synchronized boolean budget() {
        long second = clock.instant().getEpochSecond();
        if (second != window) {
            window = second;
            observations = 0;
        }
        return observations++ < 2;
    }

    @GetMapping({"/api/demo/decoy-admin-backup", "/api/demo/decoy-server-config", "/api/demo/decoy-internal-export"})
    public ResponseEntity<String> decoy(HttpServletRequest request) {
        var decoy = SocDecoy.at(request.getRequestURI());
        boolean activeVisit = consolePage != null && "GET".equals(request.getMethod()) && decoy != null;
        if (activeVisit && budget()) {
            request.setAttribute(
                    com.flarefitness.backend.service.siem.SocValidationObservation.SOURCE_EVENT,
                    events.recordDecoy(ips.resolve(request), request.getHeader("User-Agent"), decoy));
        }

        boolean showConsole = activeVisit && acceptsHtml(request);
        return ResponseEntity.status(404)
                .cacheControl(CacheControl.noStore())
                .varyBy(HttpHeaders.ACCEPT)
                .contentType(new MediaType(showConsole ? MediaType.TEXT_HTML : MediaType.TEXT_PLAIN,
                        StandardCharsets.UTF_8))
                .body(showConsole ? consolePage.replace("{{INITIAL_VIEW}}", decoy.name()) : "Not found\n");
    }

    private static boolean acceptsHtml(HttpServletRequest request) {
        try {
            return MediaType.parseMediaTypes(Collections.list(request.getHeaders(HttpHeaders.ACCEPT)))
                    .stream()
                    .anyMatch(type -> "text".equalsIgnoreCase(type.getType())
                            && "html".equalsIgnoreCase(type.getSubtype())
                            && type.getQualityValue() > 0);
        } catch (InvalidMediaTypeException invalid) {
            return false;
        }
    }

    private static String loadConsolePage() {
        try {
            return new ClassPathResource("soc/operations-console.html")
                    .getContentAsString(StandardCharsets.UTF_8);
        } catch (IOException unavailable) {
            throw new IllegalStateException("Cannot load the operations console page.", unavailable);
        }
    }
}
