package com.smartcard.simulator.api;

import com.smartcard.simulator.api.dto.ApiResponse;
import com.smartcard.simulator.api.dto.SimulatorDtos.*;
import com.smartcard.simulator.api.exception.ErrorCode;
import com.smartcard.simulator.api.exception.SimulatorException;
import com.smartcard.simulator.application.SessionManager;
import com.smartcard.simulator.config.SimulatorProperties;
import com.smartcard.simulator.domain.apdu.ApduExecutionResult;
import com.smartcard.simulator.domain.session.SimulatorSession;
import com.smartcard.simulator.infrastructure.jcardsim.JCardSimAdapter;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.time.Instant;
import java.util.regex.Pattern;

@RestController
@RequestMapping("/api/v1/simulators")
public class SimulatorController {

    private static final Pattern HEX_PATTERN = Pattern.compile("^[0-9A-Fa-f]+$");
    private static final int MIN_APDU_HEX_CHARS = 8; // 4 bytes: CLA INS P1 P2

    private final SessionManager sessionManager;
    private final SimulatorProperties properties;

    public SimulatorController(SessionManager sessionManager,
                               SimulatorProperties properties) {
        this.sessionManager = sessionManager;
        this.properties = properties;
    }

    @PostMapping
    public ResponseEntity<ApiResponse<CreateSessionResponse>> createSession(
            @Valid @RequestBody CreateSessionRequest request) {
        SimulatorSession session = sessionManager.createSession(request.cardId(), request.profile());
        CreateSessionResponse data = new CreateSessionResponse(
                session.getSessionId(),
                session.getCardId(),
                session.getStatus().name(),
                session.getCreatedAt(),
                session.getExpiresAt()
        );
        return ResponseEntity.status(HttpStatus.CREATED).body(ApiResponse.ok(data));
    }

    @GetMapping("/{sessionId}/status")
    public ResponseEntity<ApiResponse<SessionStatusResponse>> getSessionStatus(
            @PathVariable("sessionId") String sessionId) {
        SimulatorSession session = sessionManager.getSession(sessionId);
        SessionStatusResponse data = new SessionStatusResponse(
                session.getSessionId(),
                session.getCardId(),
                session.getStatus().name(),
                new AppletStatusDto(
                        session.isAppletInstalled(),
                        session.isAppletSelected(),
                        session.getAppletAid()
                ),
                session.getCreatedAt(),
                session.getLastActivityAt(),
                session.getExpiresAt()
        );
        return ResponseEntity.ok(ApiResponse.ok(data));
    }

    @PostMapping("/{sessionId}/applet/install")
    public ResponseEntity<ApiResponse<InstallAppletResponse>> installApplet(
            @PathVariable("sessionId") String sessionId,
            @Valid @RequestBody InstallAppletRequest request) {
        if (request.packageAid() != null && !request.packageAid().isBlank()) {
            JCardSimAdapter.validateAndNormalizeAid(request.packageAid(), "packageAid");
        }
        if (request.installParameters() != null && !request.installParameters().isBlank()) {
            validateHexString(request.installParameters(), "installParameters", ErrorCode.INVALID_REQUEST);
        }
        SimulatorSession session = sessionManager.installApplet(
                sessionId, request.appletAid(), request.installParameters());

        InstallAppletResponse data = new InstallAppletResponse(
                session.getSessionId(),
                session.getStatus().name(),
                session.getAppletAid(),
                session.getLastActivityAt()
        );
        return ResponseEntity.ok(ApiResponse.ok(data));
    }

    @PostMapping("/{sessionId}/apdu")
    public ResponseEntity<ApiResponse<TransmitApduResponse>> transmitApdu(
            @PathVariable("sessionId") String sessionId,
            @Valid @RequestBody TransmitApduRequest request) {
        String commandHex = request.command();
        validateApduCommandHex(commandHex);

        ApduExecutionResult result = sessionManager.transmitApdu(sessionId, commandHex);
        TransmitApduResponse data = new TransmitApduResponse(
                sessionId,
                result.commandHex(),
                result.responseHex(),
                result.dataHex(),
                result.sw1(),
                result.sw2(),
                result.statusWord(),
                result.executionTimeMs()
        );
        return ResponseEntity.ok(ApiResponse.ok(data));
    }

    @PostMapping("/{sessionId}/reset")
    public ResponseEntity<ApiResponse<ResetSessionResponse>> resetSession(
            @PathVariable("sessionId") String sessionId,
            @Valid @RequestBody ResetSessionRequest request) {
        SimulatorSession session = sessionManager.resetSession(sessionId, request.mode());
        ResetSessionResponse data = new ResetSessionResponse(
                session.getSessionId(),
                session.getStatus().name(),
                request.mode().toUpperCase(),
                session.getLastActivityAt()
        );
        return ResponseEntity.ok(ApiResponse.ok(data));
    }

    @DeleteMapping("/{sessionId}")
    public ResponseEntity<ApiResponse<TerminateSessionResponse>> terminateSession(
            @PathVariable("sessionId") String sessionId) {
        Instant terminatedAt = sessionManager.terminateSession(sessionId);
        TerminateSessionResponse data = new TerminateSessionResponse(
                sessionId,
                "TERMINATED",
                terminatedAt
        );
        return ResponseEntity.ok(ApiResponse.ok(data));
    }

    private void validateApduCommandHex(String commandHex) {
        validateHexString(commandHex, "command", ErrorCode.INVALID_APDU);
        if (commandHex.length() < MIN_APDU_HEX_CHARS) {
            throw new SimulatorException(ErrorCode.INVALID_APDU,
                    "APDU command must be at least 4 bytes (8 hex characters)");
        }
        int maxBytes = properties.getApdu().getMaxCommandBytes();
        if (commandHex.length() / 2 > maxBytes) {
            throw new SimulatorException(ErrorCode.APDU_TOO_LARGE,
                    "APDU command exceeds max allowed size of " + maxBytes + " bytes");
        }
    }

    private void validateHexString(String value, String fieldName, ErrorCode errorCode) {
        if (!HEX_PATTERN.matcher(value).matches()) {
            throw new SimulatorException(errorCode,
                    fieldName + " must contain only valid hexadecimal characters [0-9A-Fa-f]");
        }
        if (value.length() % 2 != 0) {
            throw new SimulatorException(errorCode,
                    fieldName + " must have an even number of hexadecimal characters");
        }
    }
}
