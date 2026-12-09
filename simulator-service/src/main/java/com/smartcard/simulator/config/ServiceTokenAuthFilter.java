package com.smartcard.simulator.config;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.smartcard.simulator.api.dto.ApiResponse;
import com.smartcard.simulator.api.exception.ErrorCode;
import com.smartcard.simulator.api.exception.SimulatorException;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

/**
 * Two-stage authentication filter:
 * 1) Validates Backend service token (Authorization: Bearer <SIMULATOR_SERVICE_TOKEN>).
 * 2) Validates Internal Scoped JWT (X-Internal-Token) and enforces route-level scopes.
 */
@Component
public class ServiceTokenAuthFilter extends OncePerRequestFilter {

    public static final String ATTR_JWT_CLAIMS = "simulator.internalJwtClaims";
    private static final String BEARER_PREFIX = "Bearer ";
    private static final String INTERNAL_TOKEN_HEADER = "X-Internal-Token";

    private final SimulatorProperties properties;
    private final ObjectMapper objectMapper;
    private final InternalJwtService jwtService;

    public ServiceTokenAuthFilter(SimulatorProperties properties,
                                  ObjectMapper objectMapper,
                                  InternalJwtService jwtService) {
        this.properties = properties;
        this.objectMapper = objectMapper;
        this.jwtService = jwtService;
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
        if (!verifyServiceToken(request, response)) {
            return;
        }

        if (properties.getSecurity().isJwtRequired()) {
            InternalJwtService.JwtClaims claims;
            try {
                String rawJwt = request.getHeader(INTERNAL_TOKEN_HEADER);
                claims = jwtService.verify(rawJwt);
            } catch (SimulatorException e) {
                sendError(response, e.getErrorCode(), e.getMessage());
                return;
            }

            request.setAttribute(ATTR_JWT_CLAIMS, claims);

            String requiredRouteScope = resolveRequiredRouteScope(request);
            if (requiredRouteScope != null && !claims.hasScope(requiredRouteScope)) {
                sendError(response, ErrorCode.FORBIDDEN,
                        "Insufficient scope. Required: " + requiredRouteScope);
                return;
            }
        }

        filterChain.doFilter(request, response);
    }

    private boolean verifyServiceToken(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String expectedToken = properties.getSecurity().getServiceToken();
        if (expectedToken == null || expectedToken.isBlank()) {
            sendError(response, ErrorCode.UNAUTHORIZED, "Service token is not configured");
            return false;
        }

        String authHeader = request.getHeader("Authorization");
        if (authHeader == null || !authHeader.startsWith(BEARER_PREFIX)) {
            sendError(response, ErrorCode.UNAUTHORIZED, "Missing or invalid Authorization header");
            return false;
        }

        String providedToken = authHeader.substring(BEARER_PREFIX.length()).trim();
        boolean valid = MessageDigest.isEqual(
                expectedToken.getBytes(StandardCharsets.UTF_8),
                providedToken.getBytes(StandardCharsets.UTF_8)
        );
        if (!valid) {
            sendError(response, ErrorCode.UNAUTHORIZED, "Invalid service token");
            return false;
        }
        return true;
    }

    private String resolveRequiredRouteScope(HttpServletRequest request) {
        String path = request.getRequestURI();
        String method = request.getMethod();

        if (path.startsWith("/actuator/metrics")) {
            return InternalJwtService.SCOPE_SYSTEM_READ;
        }
        if ("GET".equalsIgnoreCase(method) && path.equals("/api/v1/simulators")) {
            return InternalJwtService.SCOPE_SYSTEM_READ;
        }
        if ("GET".equalsIgnoreCase(method)
                && (path.startsWith("/api/v1/simulators/cards/") || path.endsWith("/card"))) {
            return InternalJwtService.SCOPE_SYSTEM_READ;
        }
        if ("POST".equalsIgnoreCase(method) && path.endsWith("/applet/install")) {
            return InternalJwtService.SCOPE_CARD_PROVISION;
        }
        if (path.startsWith("/api/v1/simulators")) {
            return InternalJwtService.SCOPE_CARD_USE;
        }
        return null;
    }

    private void sendError(HttpServletResponse response, ErrorCode errorCode, String message) throws IOException {
        response.setStatus(errorCode.getHttpStatus().value());
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        ApiResponse<Void> body = ApiResponse.fail(errorCode.name(), message, null);
        response.getWriter().write(objectMapper.writeValueAsString(body));
    }
}
