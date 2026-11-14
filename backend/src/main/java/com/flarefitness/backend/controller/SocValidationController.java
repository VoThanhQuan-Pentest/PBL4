package com.flarefitness.backend.controller;

import com.flarefitness.backend.service.siem.SocValidationService;

import jakarta.validation.Valid;

import org.springframework.http.*;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
public class SocValidationController {
    private final SocValidationService service;

    public SocValidationController(SocValidationService service) {
        this.service = service;
    }

    @PostMapping("/api/siem/v2/validation-runs")
    public SocValidationService.Run start(
            @Valid @RequestBody SocValidationService.Start input, Authentication auth) {
        return service.start(input, auth);
    }

    @GetMapping("/api/siem/v2/validation-runs")
    public List<SocValidationService.Run> list(Authentication auth) {
        return service.list(auth);
    }

    @GetMapping("/api/siem/v2/validation-runs/{id}")
    public SocValidationService.Run get(@PathVariable String id, Authentication auth) {
        return service.get(id, auth);
    }

    @PostMapping("/api/siem/v2/validation-runs/{id}/challenges")
    public ResponseEntity<SocValidationService.Challenge> challenge(
            @PathVariable String id,
            @Valid @RequestBody SocValidationService.Mint input,
            Authentication auth) {
        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .body(service.mint(id, input, auth));
    }

    @GetMapping("/api/siem/v2/validation-runs/{id}/challenges/{request}")
    public ResponseEntity<SocValidationService.ChallengeLookup> challenge(
            @PathVariable String id, @PathVariable String request, Authentication auth) {
        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .body(service.challenge(id, request, auth));
    }

    @PostMapping("/api/siem/v2/validation-runs/{id}/cancel")
    public SocValidationService.Run cancel(
            @PathVariable String id,
            @Valid @RequestBody SocValidationService.Cancel input,
            Authentication auth) {
        return service.cancel(id, input, auth);
    }

    @GetMapping("/api/demo/validation-probe")
    public ResponseEntity<String> probe() {
        if (!service.enabled()) return ResponseEntity.notFound().build();
        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .contentType(MediaType.TEXT_PLAIN)
                .body("OK\n");
    }
}
