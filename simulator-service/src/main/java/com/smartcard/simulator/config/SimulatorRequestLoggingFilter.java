package com.smartcard.simulator.config;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.servlet.HandlerMapping;

import java.io.IOException;

@Component
@Order(Ordered.HIGHEST_PRECEDENCE)
public class SimulatorRequestLoggingFilter extends OncePerRequestFilter {

    private static final Logger log = LoggerFactory.getLogger(SimulatorRequestLoggingFilter.class);

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return !request.getRequestURI().startsWith("/api/v1/");
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {
        long startTime = System.nanoTime();
        try {
            filterChain.doFilter(request, response);
        } finally {
            Object matchedPattern = request.getAttribute(HandlerMapping.BEST_MATCHING_PATTERN_ATTRIBUTE);
            String route = matchedPattern instanceof String pattern ? pattern : "unmatched";
            long durationMs = (System.nanoTime() - startTime) / 1_000_000;
            int status = response.getStatus();

            if (status >= 500) {
                log.error("Simulator API request method={}, route={}, status={}, durationMs={}",
                        request.getMethod(), route, status, durationMs);
            } else if (status >= 400) {
                log.warn("Simulator API request method={}, route={}, status={}, durationMs={}",
                        request.getMethod(), route, status, durationMs);
            } else {
                log.info("Simulator API request method={}, route={}, status={}, durationMs={}",
                        request.getMethod(), route, status, durationMs);
            }
        }
    }
}
