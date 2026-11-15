package com.flarefitness.backend.controller;

import com.flarefitness.backend.service.siem.SocRuleService;

import jakarta.validation.Valid;

import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/siem/v2/rules")
public class SocRuleController {
    private final SocRuleService rules;

    public SocRuleController(SocRuleService rules) {
        this.rules = rules;
    }

    @GetMapping
    public List<SocRuleService.Catalog> list() {
        return rules.list();
    }

    @GetMapping("/retired")
    public java.util.Map<String,Object> retired(){return rules.retirement();}

    @GetMapping("/{id}/revisions")
    public List<SocRuleService.Revision> revisions(@PathVariable String id) {
        return rules.revisions(id);
    }

    @GetMapping("/{id}/jobs")
    public List<SocRuleService.Job> jobs(@PathVariable String id) {
        return rules.jobs(id);
    }

    @PostMapping("/{id}/drafts")
    public SocRuleService.Revision draft(
            @PathVariable String id,
            @Valid @RequestBody SocRuleService.Draft input,
            Authentication auth) {
        return rules.draft(id, input, auth);
    }

    @PostMapping("/{id}/adopt-template")
    public SocRuleService.Revision adopt(@PathVariable String id,@Valid @RequestBody SocRuleService.Mutation input,Authentication auth) {
        return rules.adopt(id,input,auth);
    }

    @PostMapping("/{id}/refresh")
    public SocRuleService.Catalog refresh(
            @PathVariable String id,
            @Valid @RequestBody SocRuleService.Mutation input,
            Authentication auth) {
        return rules.refresh(id, input, auth);
    }

    @PostMapping("/revisions/{id}/preview")
    public SocRuleService.Job preview(
            @PathVariable String id,
            @Valid @RequestBody SocRuleService.Preview input,
            Authentication auth) {
        return rules.preview(id, input, auth);
    }

    @PostMapping("/revisions/{id}/publish")
    public SocRuleService.Job publish(
            @PathVariable String id,
            @Valid @RequestBody SocRuleService.Mutation input,
            Authentication auth) {
        return rules.publish(id, input, auth);
    }

    @PostMapping("/jobs/{id}/reconcile")
    public SocRuleService.Job reconcile(
            @PathVariable String id,
            @Valid @RequestBody SocRuleService.Mutation input,
            Authentication auth) {
        return rules.reconcile(id, input, auth);
    }

    @PostMapping("/revisions/{id}/restore")
    public SocRuleService.Revision restore(
            @PathVariable String id,
            @Valid @RequestBody SocRuleService.Mutation input,
            Authentication auth) {
        return rules.restore(id, input, auth);
    }
}
