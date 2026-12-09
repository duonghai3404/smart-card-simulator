package com.smartcard.simulator.api.dto;

import jakarta.validation.constraints.NotBlank;

import java.time.Instant;
import java.util.List;
import java.util.Map;

public final class SimulatorDtos {

    private SimulatorDtos() {
    }

    public record CreateSessionRequest(
            String cardId,
            @NotBlank(message = "profile is required")
            String profile,
            Map<String, Object> metadata
    ) {
    }

    public record CreateSessionResponse(
            String sessionId,
            String cardId,
            String status,
            Instant createdAt,
            Instant expiresAt
    ) {
    }

    public record SessionStatusResponse(
            String sessionId,
            String cardId,
            String status,
            AppletStatusDto applet,
            Instant createdAt,
            Instant lastActivityAt,
            Instant expiresAt
    ) {
    }

    public record ListSimulatorsResponse(
            List<SessionStatusResponse> sessions,
            List<String> savedCardIds
    ) {
    }

    public record CardDetailsResponse(
            String cardId,
            String appletAid,
            String cardState,
            String cardIdHex,
            String studentId,
            boolean pinInitialized,
            int pinTriesRemaining,
            boolean mustChangePin,
            boolean keyGenerated,
            String publicKeyHex,
            long transactionCounter,
            int profileBytes,
            Map<String, String> profile,
            int photoBytes,
            String photoBase64
    ) {
    }

    public record AppletStatusDto(
            boolean installed,
            boolean selected,
            String aid
    ) {
    }

    public record InstallAppletRequest(
            @NotBlank(message = "appletAid is required")
            String appletAid,
            String packageAid,
            String installParameters
    ) {
    }

    public record InstallAppletResponse(
            String sessionId,
            String status,
            String appletAid,
            Instant installedAt
    ) {
    }

    public record TransmitApduRequest(
            @NotBlank(message = "command is required")
            String command
    ) {
    }

    public record TransmitApduResponse(
            String sessionId,
            String command,
            String response,
            String data,
            String sw1,
            String sw2,
            String statusWord,
            long executionTimeMs
    ) {
    }

    public record ResetSessionRequest(
            @NotBlank(message = "mode is required")
            String mode
    ) {
    }

    public record ResetSessionResponse(
            String sessionId,
            String status,
            String resetMode,
            Instant resetAt
    ) {
    }

    public record TerminateSessionResponse(
            String sessionId,
            String status,
            Instant terminatedAt
    ) {
    }
}
