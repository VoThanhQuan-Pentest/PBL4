package com.flarefitness.backend.controller;

import com.flarefitness.backend.exception.UnauthorizedException;
import com.flarefitness.backend.security.*;
import com.flarefitness.backend.service.siem.*;

import jakarta.servlet.http.*;

import org.springframework.http.MediaType;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

@RestController
@RequestMapping("/api/siem/v2/events")
public class SocEventsController {
    public static final String AUTHORIZED_STREAM =
            SocEventsController.class.getName() + ".AUTHORIZED_STREAM";
    private final SocChangeFeed feed;
    private final SocEventStreams streams;

    public SocEventsController(SocChangeFeed feed, SocEventStreams streams) {
        this.feed = feed;
        this.streams = streams;
    }

    @GetMapping("/watermark")
    public SocChangeFeed.Watermark watermark() {
        return feed.watermark();
    }

    @GetMapping(produces = MediaType.TEXT_EVENT_STREAM_VALUE)
    public SseEmitter events(
            Authentication auth,
            HttpServletRequest request,
            HttpServletResponse response,
            @RequestHeader(value = "Last-Event-ID", required = false) String cursor) {
        if (auth == null
                || !(auth.getPrincipal() instanceof CurrentUserPrincipal principal)
                || !(request.getAttribute(JwtAuthenticationFilter.CURRENT_TOKEN_REQUEST_ATTRIBUTE)
                        instanceof String token))
            throw new UnauthorizedException("Session unavailable.");
        response.setHeader("Cache-Control", "no-store");
        response.setHeader("X-Accel-Buffering", "no");
        var stream = streams.open(principal.getUser().getId(), token, cursor);
        request.setAttribute(AUTHORIZED_STREAM, Boolean.TRUE);
        return stream;
    }
}
