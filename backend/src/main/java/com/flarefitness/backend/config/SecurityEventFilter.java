package com.flarefitness.backend.config;

import com.flarefitness.backend.security.CurrentUserPrincipal;
import com.flarefitness.backend.security.IpAddressResolver;
import com.flarefitness.backend.security.JwtAuthenticationFilter;
import com.flarefitness.backend.service.siem.SecurityEventService;
import com.flarefitness.backend.service.siem.SecuritySessionContext;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

/** Runs inside Spring Security after JWT lookup, so actor IDs come from the server principal. */
public class SecurityEventFilter extends OncePerRequestFilter {
    private static final Logger LOGGER = LoggerFactory.getLogger(SecurityEventFilter.class);
    private final SecurityEventService events;
    private final IpAddressResolver ipResolver;

    public SecurityEventFilter(SecurityEventService events, IpAddressResolver ipResolver) {
        this.events = events;
        this.ipResolver = ipResolver;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                                    FilterChain chain) throws ServletException, IOException {
        try {
            chain.doFilter(request, response);
        } finally {
            if (events.isEnabled() && com.flarefitness.backend.service.siem.SocDecoy.at(request.getRequestURI()) == null) {
                Authentication auth = SecurityContextHolder.getContext().getAuthentication();
                if (auth != null && auth.getPrincipal() instanceof CurrentUserPrincipal principal
                        && "ROLE_CUSTOMER".equals(CurrentUserPrincipal.toAuthority(principal.getUser().getRole()))) {
                    try {
                        events.recordCustomerRequest(principal.getUser().getId(), ipResolver.resolve(request),
                                request.getMethod(), request.getRequestURI(), response.getStatus(),
                                request.getHeader("User-Agent"),
                                request.getAttribute(JwtAuthenticationFilter.SESSION_TELEMETRY_REQUEST_ATTRIBUTE)
                                        instanceof SecuritySessionContext session ? session : null);
                    } catch (RuntimeException exception) {
                        LOGGER.warn("Security event persistence failed exceptionType={}",
                                exception.getClass().getSimpleName());
                    }
                } else if ((auth==null || !(auth.getPrincipal() instanceof CurrentUserPrincipal))
                        && "GET".equals(request.getMethod()) && response.getStatus()<400
                        && (request.getRequestURI().equals("/api/products") || request.getRequestURI().startsWith("/api/products/")
                            || request.getRequestURI().startsWith("/api/reviews/products/"))) {
                    // A guest observation never supplies an account or session response target.
                    try {
                        events.recordCustomerRequest(null,ipResolver.resolve(request),request.getMethod(),
                                request.getRequestURI(),response.getStatus(),request.getHeader("User-Agent"));
                    } catch(RuntimeException exception) {
                        LOGGER.warn("Guest event persistence failed exceptionType={}",exception.getClass().getSimpleName());
                    }
                }
            }
        }
    }

}
