package com.flarefitness.backend.config;

import com.flarefitness.backend.service.siem.SocValidationObservation;

import jakarta.servlet.*;
import jakarta.servlet.http.*;

import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/** Outside JWT lookup so it also observes 401/503 early returns, without changing them. */
public class SocValidationProbeFilter extends OncePerRequestFilter {
    private final SocValidationObservation observations;

    public SocValidationProbeFilter(SocValidationObservation observations) {
        this.observations = observations;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return !"GET".equals(request.getMethod())
                || !("/api/demo/validation-probe".equals(request.getRequestURI())
                        || com.flarefitness.backend.service.siem.SocDecoy.at(request.getRequestURI()) != null);
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws IOException, ServletException {
        response.setHeader("Cache-Control", "no-store");
        try {
            chain.doFilter(request, response);
        } finally {
            try {
                observations.observe(request, response.getStatus());
            } catch (RuntimeException unavailable) {
                // Missing durable proof yields INCONCLUSIVE. Never turn a denied token into
                // authentication.
                org.slf4j.LoggerFactory.getLogger(getClass())
                        .warn(
                                "Validation observation unavailable type={}",
                                unavailable.getClass().getSimpleName());
            }
        }
    }
}
