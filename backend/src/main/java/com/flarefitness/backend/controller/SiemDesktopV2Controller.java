package com.flarefitness.backend.controller;

import com.flarefitness.backend.service.siem.SiemDesktopV2Service;

import jakarta.validation.Valid;

import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/siem/v2")
public class SiemDesktopV2Controller {
    private final SiemDesktopV2Service service;
    private final com.flarefitness.backend.service.siem.SocResourceReadiness resources;

    public SiemDesktopV2Controller(SiemDesktopV2Service service,
            com.flarefitness.backend.service.siem.SocResourceReadiness resources) {
        this.service = service;
        this.resources = resources;
    }

    @GetMapping("/resource-readiness")
    public com.flarefitness.backend.service.siem.SocResourceReadiness.Readiness resources() {
        return resources.current();
    }

    @GetMapping("/pipeline-health")
    public SiemDesktopV2Service.Diagnostics health() {
        return service.diagnostics();
    }

    @GetMapping("/incidents/{id}/investigation")
    public SiemDesktopV2Service.Investigation investigation(@PathVariable String id) {
        return service.investigation(id);
    }

    @GetMapping("/incidents/{id}/accounts/{account}/sessions")
    public SiemDesktopV2Service.SessionPage sessions(
            @PathVariable String id,
            @PathVariable String account,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "50") int size) {
        return service.sessions(id, account, page, size);
    }

    @PostMapping("/incidents/{id}/sessions/{session}/revoke")
    public SiemDesktopV2Service.Response revoke(
            @PathVariable String id,
            @PathVariable String session,
            @Valid @RequestBody SiemDesktopV2Service.Revoke request,
            Authentication auth) {
        return service.revoke(id, session, request, auth);
    }

    @GetMapping("/groups")
    public com.flarefitness.backend.dto.common.PageResponse<SiemDesktopV2Service.Group> groups(
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "50") int size) {
        return service.groups(page, size);
    }

    @PostMapping("/groups")
    public SiemDesktopV2Service.Group create(
            @Valid @RequestBody SiemDesktopV2Service.CreateGroup request, Authentication auth) {
        return service.createGroup(request, auth);
    }

    @GetMapping("/groups/{id}")
    public SiemDesktopV2Service.Group group(@PathVariable String id) {
        return service.group(id);
    }

    @PostMapping("/groups/{id}/members")
    public SiemDesktopV2Service.Group member(
            @PathVariable String id,
            @Valid @RequestBody SiemDesktopV2Service.Member request,
            Authentication auth) {
        return service.member(id, request, auth);
    }

    @PostMapping("/ip-blocks")
    public com.flarefitness.backend.dto.siem.PreventionDtos.IpBlock block(
            @Valid @RequestBody SiemDesktopV2Service.IpRequest request, Authentication auth) {
        return service.block(request, auth);
    }

    @GetMapping("/operations/{request}")
    public SiemDesktopV2Service.Operation operation(
            @PathVariable String request, Authentication auth) {
        return service.operation(request, auth);
    }
}
