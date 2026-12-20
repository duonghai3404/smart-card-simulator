package com.smartcard.simulator.api;

import com.smartcard.applet.CardConstants;
import com.smartcard.applet.CardSnapshot;
import com.smartcard.simulator.api.dto.ApiResponse;
import com.smartcard.simulator.api.dto.SimulatorDtos.*;
import com.smartcard.simulator.api.exception.ErrorCode;
import com.smartcard.simulator.api.exception.SimulatorException;
import com.smartcard.simulator.application.SessionManager;
import com.smartcard.simulator.config.InternalJwtService;
import com.smartcard.simulator.config.ServiceTokenAuthFilter;
import com.smartcard.simulator.config.SimulatorProperties;
import com.smartcard.simulator.domain.apdu.ApduExecutionResult;
import com.smartcard.simulator.domain.session.SimulatorSession;
import com.smartcard.simulator.infrastructure.jcardsim.JCardSimAdapter;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

@RestController
@RequestMapping("/api/v1/simulators")
public class SimulatorController {

    private static final Pattern HEX_PATTERN = Pattern.compile("^[0-9A-Fa-f]+$");
    private static final HexFormat HEX = HexFormat.of().withUpperCase();
    private static final int MIN_APDU_HEX_CHARS = 8; // 4 bytes: CLA INS P1 P2

    private final SessionManager sessionManager;
    private final SimulatorProperties properties;

    public SimulatorController(SessionManager sessionManager,
                               SimulatorProperties properties) {
        this.sessionManager = sessionManager;
        this.properties = properties;
    }

    @GetMapping
    public ResponseEntity<ApiResponse<ListSimulatorsResponse>> listSimulators() {
        List<SessionStatusResponse> sessions = sessionManager.listActiveSessions().stream()
                .map(this::toSessionStatusResponse)
                .toList();
        List<String> savedCardIds = sessionManager.listSavedCardIds();
        return ResponseEntity.ok(ApiResponse.ok(new ListSimulatorsResponse(sessions, savedCardIds)));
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
        return ResponseEntity.ok(ApiResponse.ok(toSessionStatusResponse(session)));
    }

    private SessionStatusResponse toSessionStatusResponse(SimulatorSession session) {
        return new SessionStatusResponse(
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
            @Valid @RequestBody TransmitApduRequest request,
            HttpServletRequest httpRequest) {
        String commandHex = request.command();
        validateApduCommandHex(commandHex);
        enforceApduScope(httpRequest, commandHex);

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
            @Valid @RequestBody ResetSessionRequest request,
            HttpServletRequest httpRequest) {
        if ("RECREATE".equalsIgnoreCase(request.mode())) {
            requireScope(httpRequest, InternalJwtService.SCOPE_CARD_ADMIN);
        }
        SimulatorSession session = sessionManager.resetSession(sessionId, request.mode());
        ResetSessionResponse data = new ResetSessionResponse(
                session.getSessionId(),
                session.getStatus().name(),
                request.mode().toUpperCase(),
                session.getLastActivityAt()
        );
        return ResponseEntity.ok(ApiResponse.ok(data));
    }

    @GetMapping("/{sessionId}/card")
    public ResponseEntity<ApiResponse<CardDetailsResponse>> getSessionCardDetails(
            @PathVariable("sessionId") String sessionId) {
        SimulatorSession session = sessionManager.getSession(sessionId);
        CardSnapshot snapshot = sessionManager.getSessionCardSnapshot(sessionId);
        return ResponseEntity.ok(ApiResponse.ok(toCardDetailsResponse(session.getCardId(), snapshot)));
    }

    @GetMapping("/cards/{cardId}")
    public ResponseEntity<ApiResponse<CardDetailsResponse>> getSavedCardDetails(
            @PathVariable("cardId") String cardId) {
        CardSnapshot snapshot = sessionManager.getSavedCardSnapshot(cardId);
        return ResponseEntity.ok(ApiResponse.ok(toCardDetailsResponse(cardId, snapshot)));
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

    private void enforceApduScope(HttpServletRequest request, String commandHex) {
        String normalized = commandHex.replaceAll("\\s+", "").toUpperCase();
        if (normalized.length() < 4) {
            return;
        }
        byte ins = (byte) Integer.parseInt(normalized.substring(2, 4), 16);
        if (ins == CardConstants.INS_INITIALIZE_CARD || ins == CardConstants.INS_GENERATE_KEY_PAIR
                || ins == CardConstants.INS_GENERATE_RSA_KEY_PAIR) {
            requireScope(request, InternalJwtService.SCOPE_CARD_PROVISION);
        } else if (ins == CardConstants.INS_BLOCK_CARD
                || ins == CardConstants.INS_UNBLOCK_CARD
                || ins == CardConstants.INS_TERMINATE_CARD
                || ins == CardConstants.INS_RESET_PIN) {
            requireScope(request, InternalJwtService.SCOPE_CARD_ADMIN);
        } else {
            requireScope(request, InternalJwtService.SCOPE_CARD_USE);
        }
    }

    private void requireScope(HttpServletRequest request, String requiredScope) {
        if (!properties.getSecurity().isJwtRequired()) {
            return;
        }
        Object attr = request.getAttribute(ServiceTokenAuthFilter.ATTR_JWT_CLAIMS);
        if (!(attr instanceof InternalJwtService.JwtClaims claims) || !claims.hasScope(requiredScope)) {
            throw new SimulatorException(ErrorCode.FORBIDDEN,
                    "Insufficient scope. Required: " + requiredScope);
        }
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

    private CardDetailsResponse toCardDetailsResponse(String cardId, CardSnapshot snapshot) {
        byte[] cardIdBytes = snapshot.getCardId();
        String cardIdHex = cardIdBytes.length > 0 ? HEX.formatHex(cardIdBytes) : "";

        byte[] studentIdBytes = snapshot.getStudentId();
        String studentId = studentIdBytes.length > 0
                ? new String(studentIdBytes, StandardCharsets.UTF_8)
                : "";

        byte[] pubKeyBytes = snapshot.getPublicKeyW();
        String publicKeyHex = (snapshot.isKeyGenerated() && pubKeyBytes.length > 0)
                ? HEX.formatHex(pubKeyBytes)
                : null;

        long counter = parseUnsignedIntBigEndian(snapshot.getTransactionCounter());
        byte[] profileBytes = snapshot.getProfileData();
        Map<String, String> profile = snapshot.isDataEncrypted()
                ? Map.of()
                : parseProfileTlv(profileBytes);

        byte[] photoBytes = snapshot.getPhotoData();
        int photoLength = snapshot.isDataEncrypted() ? snapshot.getPhotoPlainLen() : photoBytes.length;
        String photoBase64 = (!snapshot.isDataEncrypted() && photoBytes.length > 0)
                ? Base64.getEncoder().encodeToString(photoBytes)
                : null;

        return new CardDetailsResponse(
                cardId,
                snapshot.getAppletAid(),
                mapCardState(snapshot.getCardState()),
                formatCardIdDisplay(cardIdBytes),
                studentId,
                snapshot.getPinBytes().length > 0,
                snapshot.getPinTriesRemaining() & 0xFF,
                snapshot.isMustChangePin(),
                snapshot.isKeyGenerated(),
                publicKeyHex,
                counter,
                profileBytes.length,
                profile,
                photoLength,
                photoBase64
        );
    }

    private static String formatCardIdDisplay(byte[] cardIdBytes) {
        if (cardIdBytes == null || cardIdBytes.length == 0) {
            return "";
        }
        boolean printableAscii = true;
        for (byte b : cardIdBytes) {
            int c = b & 0xFF;
            boolean ok = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z')
                    || (c >= 'a' && c <= 'z') || c == '-' || c == '_';
            if (!ok) {
                printableAscii = false;
                break;
            }
        }
        return printableAscii
                ? new String(cardIdBytes, StandardCharsets.US_ASCII)
                : HEX.formatHex(cardIdBytes);
    }

    private static long parseUnsignedIntBigEndian(byte[] bytes) {
        if (bytes == null || bytes.length < 4) {
            return 0L;
        }
        return ((long) (bytes[0] & 0xFF) << 24)
                | ((long) (bytes[1] & 0xFF) << 16)
                | ((long) (bytes[2] & 0xFF) << 8)
                | (long) (bytes[3] & 0xFF);
    }

    private static String mapCardState(byte state) {
        return switch (state) {
            case CardConstants.STATE_UNINITIALIZED -> "UNINITIALIZED";
            case CardConstants.STATE_INITIALIZED -> "INITIALIZED";
            case CardConstants.STATE_ACTIVE -> "ACTIVE";
            case CardConstants.STATE_BLOCKED -> "BLOCKED";
            case CardConstants.STATE_TERMINATED -> "TERMINATED";
            default -> "UNKNOWN_" + (state & 0xFF);
        };
    }

    private static Map<String, String> parseProfileTlv(byte[] data) {
        Map<String, String> result = new LinkedHashMap<>();
        if (data == null || data.length < 3 || data[0] != CardConstants.PROFILE_SCHEMA_VERSION) {
            return result;
        }
        int pos = 1;
        while (pos + 2 <= data.length) {
            byte tag = data[pos++];
            int len = data[pos++] & 0xFF;
            if (pos + len > data.length) {
                break;
            }
            String value = new String(data, pos, len, StandardCharsets.UTF_8);
            pos += len;
            result.put(mapProfileTag(tag), value);
        }
        return result;
    }

    private static String mapProfileTag(byte tag) {
        return switch (tag) {
            case CardConstants.PROFILE_TAG_STUDENT_CODE -> "studentCode";
            case CardConstants.PROFILE_TAG_FULL_NAME -> "fullName";
            case CardConstants.PROFILE_TAG_EMAIL -> "email";
            case CardConstants.PROFILE_TAG_FACULTY -> "faculty";
            case CardConstants.PROFILE_TAG_MAJOR -> "major";
            case CardConstants.PROFILE_TAG_CLASS_NAME -> "className";
            case CardConstants.PROFILE_TAG_ACADEMIC_YEAR -> "academicYear";
            case CardConstants.PROFILE_TAG_CARD_SERIAL -> "cardSerial";
            default -> String.format("tag_0x%02X", tag & 0xFF);
        };
    }
}
