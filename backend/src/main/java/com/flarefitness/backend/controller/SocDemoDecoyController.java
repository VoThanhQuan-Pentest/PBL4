package com.flarefitness.backend.controller;

import com.flarefitness.backend.security.IpAddressResolver;
import com.flarefitness.backend.service.siem.SecurityEventService;
import com.flarefitness.backend.service.siem.SocDecoy;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Clock;

/** An inert fixed 404. It never reads a backup, executes input, or returns credentials. */
@RestController
public class SocDemoDecoyController {
    private final SecurityEventService events;
    private final IpAddressResolver ips;
    private final boolean enabled;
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
        this.enabled = enabled;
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
        if (enabled && "GET".equals(request.getMethod()) && decoy != null && budget())
            request.setAttribute(
                    com.flarefitness.backend.service.siem.SocValidationObservation.SOURCE_EVENT,
                    events.recordDecoy(ips.resolve(request), request.getHeader("User-Agent"), decoy));
        return ResponseEntity.status(404)
                .cacheControl(CacheControl.noStore())
                .header("Content-Type", "text/plain;charset=UTF-8")
                .body("Not found\n");
    }
}
