package com.smartcard.simulator.config;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.smartcard.simulator.api.dto.ApiResponse;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Lightweight per-second rate limiter protecting the Simulator API from request floods.
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 10)
public class RateLimitFilter extends OncePerRequestFilter {

    private final SimulatorProperties properties;
    private final ObjectMapper objectMapper;

    private final AtomicLong currentWindowSecond = new AtomicLong(0L);
    private final AtomicInteger requestCount = new AtomicInteger(0);

    public RateLimitFilter(SimulatorProperties properties, ObjectMapper objectMapper) {
        this.properties = properties;
        this.objectMapper = objectMapper;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        if ("OPTIONS".equalsIgnoreCase(request.getMethod())) {
            return true;
        }
        String path = request.getRequestURI();
        return path.startsWith("/actuator/health") || path.equals("/health") || path.equals("/actuator/info");
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {
        int limit = properties.getSecurity().getRateLimitPerSecond();
        if (limit > 0) {
            long nowSec = Instant.now().getEpochSecond();
            long prevSec = currentWindowSecond.get();
            if (nowSec != prevSec && currentWindowSecond.compareAndSet(prevSec, nowSec)) {
                requestCount.set(0);
            }
            if (requestCount.incrementAndGet() > limit) {
                response.setStatus(HttpStatus.TOO_MANY_REQUESTS.value());
                response.setContentType(MediaType.APPLICATION_JSON_VALUE);
                response.setCharacterEncoding(StandardCharsets.UTF_8.name());
                ApiResponse<Void> body = ApiResponse.fail(
                        "RATE_LIMIT_EXCEEDED",
                        "Request rate limit exceeded (" + limit + " req/s)",
                        null
                );
                response.getWriter().write(objectMapper.writeValueAsString(body));
                return;
            }
        }
        filterChain.doFilter(request, response);
    }
}
