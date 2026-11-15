package com.flarefitness.backend.controller;

import com.flarefitness.backend.service.siem.SocAutomationService;

import jakarta.validation.Valid;

import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
@RequestMapping("/api/siem/v2/automation")
public class SocAutomationController {
    private final SocAutomationService automation;

    public SocAutomationController(SocAutomationService automation) {
        this.automation = automation;
    }

    @GetMapping
    public Map<String, Object> status(Authentication auth) {
        return automation.status(auth);
    }

    @PostMapping("/sessions")
    public Map<String, Object> start(
            @Valid @RequestBody SocAutomationService.Start input, Authentication auth) {
        return automation.start(input, auth);
    }

    @GetMapping("/sessions/{id}")
    public Map<String, Object> session(@PathVariable String id, Authentication auth) {
        return automation.session(id, auth);
    }

    @GetMapping("/operations/{request}")
    public Map<String, Object> operation(@PathVariable String request, Authentication auth) {
        return automation.lookup(request, auth);
    }

    @PostMapping("/sessions/{id}/stop")
    public Map<String, Object> stop(
            @PathVariable String id,
            @Valid @RequestBody SocAutomationService.Mutation input,
            Authentication auth) {
        return automation.stop(id, input, auth);
    }

    @PostMapping("/sessions/{id}/release-blocks")
    public Map<String, Object> releaseAll(
            @PathVariable String id,
            @Valid @RequestBody SocAutomationService.Mutation input,
            Authentication auth) {
        return automation.releaseSessionBlocks(id, input, auth);
    }

    @GetMapping("/incidents/{id}")
    public Map<String, Object> incident(@PathVariable String id, Authentication auth) {
        return automation.incident(id, auth);
    }

    @GetMapping("/decisions")
    public SocAutomationService.Page decisions(
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "25") int size,
            Authentication auth) {
        return automation.decisions(page, size, auth);
    }

    @GetMapping("/decisions/{id}")
    public Map<String, Object> decision(@PathVariable String id, Authentication auth) {
        return automation.decision(id, auth);
    }

    @PostMapping("/decisions/{id}/release")
    public Map<String, Object> release(
            @PathVariable String id,
            @Valid @RequestBody SocAutomationService.Mutation input,
            Authentication auth) {
        return automation.release(id, input, auth);
    }

    @PostMapping("/decisions/{id}/reset-cooldown")
    public Map<String, Object> reset(
            @PathVariable String id,
            @Valid @RequestBody SocAutomationService.Mutation input,
            Authentication auth) {
        return automation.resetCooldown(id, input, auth);
    }
}
