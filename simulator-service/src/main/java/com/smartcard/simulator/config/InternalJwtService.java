package com.smartcard.simulator.config;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.smartcard.simulator.api.exception.ErrorCode;
import com.smartcard.simulator.api.exception.SimulatorException;
import org.springframework.stereotype.Component;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Base64;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/**
 * Verifies and issues short-lived HS256 internal JWTs carrying Backend role/scope claims.
 */
@Component
public class InternalJwtService {

    public static final String SCOPE_CARD_USE = "card:use";
    public static final String SCOPE_CARD_PROVISION = "card:provision";
    public static final String SCOPE_CARD_ADMIN = "card:admin";
    public static final String SCOPE_SYSTEM_READ = "system:read";

    public static final Set<String> ALL_ADMIN_SCOPES = Set.of(
            SCOPE_CARD_USE, SCOPE_CARD_PROVISION, SCOPE_CARD_ADMIN, SCOPE_SYSTEM_READ);

    private static final String HMAC_ALG = "HmacSHA256";
    private static final Base64.Decoder B64_URL_DECODER = Base64.getUrlDecoder();
    private static final Base64.Encoder B64_URL_ENCODER = Base64.getUrlEncoder().withoutPadding();

    private final SimulatorProperties properties;
    private final ObjectMapper objectMapper;

    public InternalJwtService(SimulatorProperties properties, ObjectMapper objectMapper) {
        this.properties = properties;
        this.objectMapper = objectMapper;
    }

    public record JwtClaims(String subject, String role, Set<String> scopes, Instant expiresAt) {
        public boolean hasScope(String requiredScope) {
            return scopes.contains(requiredScope);
        }
    }

    public JwtClaims verify(String rawToken) {
        String secret = properties.getSecurity().getJwtSecret();
        if (secret == null || secret.isBlank()) {
            throw new SimulatorException(ErrorCode.UNAUTHORIZED, "Internal JWT secret is not configured");
        }
        if (rawToken == null || rawToken.isBlank()) {
            throw new SimulatorException(ErrorCode.UNAUTHORIZED, "Missing internal JWT token");
        }

        String token = rawToken.startsWith("Bearer ") ? rawToken.substring(7).trim() : rawToken.trim();
        String[] parts = token.split("\\.");
        if (parts.length != 3) {
            throw new SimulatorException(ErrorCode.UNAUTHORIZED, "Malformed internal JWT");
        }

        byte[] expectedSig = hmacSha256(parts[0] + "." + parts[1], secret);
        byte[] actualSig;
        try {
            actualSig = B64_URL_DECODER.decode(parts[2]);
        } catch (IllegalArgumentException e) {
            throw new SimulatorException(ErrorCode.UNAUTHORIZED, "Invalid internal JWT signature encoding");
        }
        if (!MessageDigest.isEqual(expectedSig, actualSig)) {
            throw new SimulatorException(ErrorCode.UNAUTHORIZED, "Invalid internal JWT signature");
        }

        Map<String, Object> header = decodeJsonPart(parts[0], "header");
        if (!"HS256".equals(header.get("alg"))) {
            throw new SimulatorException(ErrorCode.UNAUTHORIZED, "Unsupported internal JWT algorithm");
        }

        Map<String, Object> payload = decodeJsonPart(parts[1], "payload");
        Object expObj = payload.get("exp");
        if (!(expObj instanceof Number expNum)) {
            throw new SimulatorException(ErrorCode.UNAUTHORIZED, "Internal JWT missing exp claim");
        }
        Instant expiresAt = Instant.ofEpochSecond(expNum.longValue());
        if (Instant.now().isAfter(expiresAt)) {
            throw new SimulatorException(ErrorCode.UNAUTHORIZED, "Internal JWT has expired");
        }

        String subject = payload.get("sub") instanceof String s ? s : "";
        String role = payload.get("role") instanceof String r ? r : "";
        Set<String> scopes = extractScopes(payload, role);

        return new JwtClaims(subject, role, Collections.unmodifiableSet(scopes), expiresAt);
    }

    public String createToken(String subject, String role, Set<String> scopes, long ttlSeconds) {
        String secret = properties.getSecurity().getJwtSecret();
        try {
            String headerJson = objectMapper.writeValueAsString(Map.of("alg", "HS256", "typ", "JWT"));
            Map<String, Object> payload = new LinkedHashMap<>();
            long now = Instant.now().getEpochSecond();
            payload.put("sub", subject);
            if (role != null && !role.isBlank()) {
                payload.put("role", role);
            }
            if (scopes != null && !scopes.isEmpty()) {
                payload.put("scopes", scopes);
            }
            payload.put("iat", now);
            payload.put("exp", now + ttlSeconds);
            String payloadJson = objectMapper.writeValueAsString(payload);

            String signingInput = B64_URL_ENCODER.encodeToString(headerJson.getBytes(StandardCharsets.UTF_8))
                    + "."
                    + B64_URL_ENCODER.encodeToString(payloadJson.getBytes(StandardCharsets.UTF_8));
            String sig = B64_URL_ENCODER.encodeToString(hmacSha256(signingInput, secret));
            return signingInput + "." + sig;
        } catch (Exception e) {
            throw new IllegalStateException("Failed to sign internal JWT", e);
        }
    }

    private Set<String> extractScopes(Map<String, Object> payload, String role) {
        Set<String> scopes = new HashSet<>();
        if ("ADMIN".equalsIgnoreCase(role)) {
            scopes.addAll(ALL_ADMIN_SCOPES);
        }
        Object scopesObj = payload.get("scopes");
        if (scopesObj instanceof Collection<?> col) {
            for (Object item : col) {
                if (item instanceof String str && !str.isBlank()) {
                    scopes.add(str.trim());
                }
            }
        }
        Object scopeStr = payload.get("scope");
        if (scopeStr instanceof String s && !s.isBlank()) {
            for (String token : s.trim().split("\\s+")) {
                if (!token.isBlank()) {
                    scopes.add(token);
                }
            }
        }
        return scopes;
    }

    private Map<String, Object> decodeJsonPart(String b64Url, String partName) {
        try {
            byte[] jsonBytes = B64_URL_DECODER.decode(b64Url);
            return objectMapper.readValue(jsonBytes, new TypeReference<>() {
            });
        } catch (Exception e) {
            throw new SimulatorException(ErrorCode.UNAUTHORIZED, "Invalid internal JWT " + partName);
        }
    }

    private byte[] hmacSha256(String data, String secret) {
        try {
            Mac mac = Mac.getInstance(HMAC_ALG);
            mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), HMAC_ALG));
            return mac.doFinal(data.getBytes(StandardCharsets.UTF_8));
        } catch (Exception e) {
            throw new SimulatorException(ErrorCode.SIMULATOR_INTERNAL_ERROR, "HMAC calculation failed", e.getMessage());
        }
    }
}
