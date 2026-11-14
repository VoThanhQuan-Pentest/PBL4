package com.flarefitness.backend.controller;

import com.flarefitness.backend.service.siem.SocTraceService;

import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/siem/v2/traces")
public class SocTraceController {
    private final SocTraceService service;

    public SocTraceController(SocTraceService service) {
        this.service = service;
    }

    @GetMapping("/{id}")
    public SocTraceService.Trace read(@PathVariable String id) {
        return service.read(id);
    }
}
