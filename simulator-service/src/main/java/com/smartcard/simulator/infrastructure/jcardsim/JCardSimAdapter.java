package com.smartcard.simulator.infrastructure.jcardsim;

import com.licel.jcardsim.smartcardio.CardSimulator;
import com.licel.jcardsim.utils.AIDUtil;
import com.smartcard.applet.AppletLifecycleHook;
import com.smartcard.applet.CardSnapshot;
import com.smartcard.applet.StudentCardApplet;
import com.smartcard.simulator.api.exception.ErrorCode;
import com.smartcard.simulator.api.exception.SimulatorException;
import com.smartcard.simulator.domain.apdu.ApduExecutionResult;
import javacard.framework.AID;
import org.springframework.stereotype.Component;

import javax.smartcardio.CommandAPDU;
import javax.smartcardio.ResponseAPDU;
import java.util.HexFormat;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

@Component
public class JCardSimAdapter {

    private static final HexFormat HEX = HexFormat.of().withUpperCase();
    private static final int MIN_AID_BYTES = 5;
    private static final int MAX_AID_BYTES = 16;
    private static final long DEFAULT_TIMEOUT_MS = 5000L;

    private final ExecutorService apduExecutor = Executors.newCachedThreadPool(r -> {
        Thread t = new Thread(r, "jcardsim-apdu-worker");
        t.setDaemon(true);
        return t;
    });

    public CardSimulator createSimulator() {
        try {
            return new CardSimulator();
        } catch (Exception e) {
            throw new SimulatorException(ErrorCode.SIMULATOR_INTERNAL_ERROR,
                    "Failed to initialize jCardSim runtime", e.getMessage());
        }
    }

    /**
     * Validates and normalizes a Java Card AID according to ISO/IEC 7816-4 & 7816-5:
     * even-length hex, 5-16 bytes, RID high nibble A/D/E/F, and non-zero.
     */
    public static String validateAndNormalizeAid(String aidHex, String fieldName) {
        String normalized = normalizeHex(aidHex);
        if (normalized.isEmpty() || !normalized.matches("^[0-9A-F]+$") || normalized.length() % 2 != 0) {
            throw new SimulatorException(ErrorCode.INVALID_REQUEST,
                    fieldName + " must be a valid even-length hexadecimal string");
        }

        int byteLength = normalized.length() / 2;
        if (byteLength < MIN_AID_BYTES || byteLength > MAX_AID_BYTES) {
            throw new SimulatorException(ErrorCode.INVALID_REQUEST,
                    fieldName + " must be between " + MIN_AID_BYTES + " and " + MAX_AID_BYTES
                            + " bytes (10-32 hex characters)");
        }

        char ridCategory = normalized.charAt(0);
        if (ridCategory != 'A' && ridCategory != 'D' && ridCategory != 'E' && ridCategory != 'F') {
            throw new SimulatorException(ErrorCode.INVALID_REQUEST,
                    fieldName + " RID must start with ISO 7816-5 category A, D, E, or F");
        }

        if (normalized.startsWith("0000000000")) {
            throw new SimulatorException(ErrorCode.INVALID_REQUEST,
                    fieldName + " RID cannot be all zeros");
        }

        return normalized;
    }

    public record InstalledApplet(String appletAid, StudentCardApplet appletInstance) {
    }

    public InstalledApplet installApplet(CardSimulator simulator, String appletAidHex, String installParametersHex) {
        String normalizedAid = validateAndNormalizeAid(appletAidHex, "appletAid");

        AppletLifecycleHook.beginCapture();
        try {
            AID aid = AIDUtil.create(normalizedAid);
            if (installParametersHex != null && !installParametersHex.isBlank()) {
                byte[] params = parseHex(normalizeHex(installParametersHex));
                simulator.installApplet(aid, StudentCardApplet.class, params, (short) 0, (byte) params.length);
            } else {
                simulator.installApplet(aid, StudentCardApplet.class);
            }
            StudentCardApplet appletInstance = AppletLifecycleHook.finishCapture();
            return new InstalledApplet(normalizedAid, appletInstance);
        } catch (SimulatorException e) {
            throw e;
        } catch (Exception e) {
            throw new SimulatorException(ErrorCode.SIMULATOR_INTERNAL_ERROR,
                    "Failed to install applet into simulator", e.getMessage());
        } finally {
            AppletLifecycleHook.clear();
        }
    }

    public InstalledApplet restoreFromSnapshot(CardSimulator simulator, CardSnapshot snapshot) {
        InstalledApplet installed = installApplet(simulator, snapshot.getAppletAid(), null);
        if (installed.appletInstance() == null) {
            throw new SimulatorException(ErrorCode.SIMULATOR_INTERNAL_ERROR,
                    "Failed to capture StudentCardApplet instance during restore");
        }
        installed.appletInstance().restoreSnapshot(snapshot);
        return installed;
    }

    public ApduExecutionResult transmit(CardSimulator simulator, String commandHex) {
        return transmit(simulator, commandHex, DEFAULT_TIMEOUT_MS);
    }

    public ApduExecutionResult transmit(CardSimulator simulator, String commandHex, long timeoutMs) {
        String normalizedCmd = normalizeHex(commandHex);
        byte[] cmdBytes = parseHex(normalizedCmd);

        CommandAPDU commandAPDU;
        try {
            commandAPDU = new CommandAPDU(cmdBytes);
        } catch (IllegalArgumentException e) {
            throw new SimulatorException(ErrorCode.INVALID_APDU,
                    "Malformed APDU command: " + e.getMessage());
        }

        long effectiveTimeoutMs = timeoutMs > 0 ? timeoutMs : DEFAULT_TIMEOUT_MS;
        long startNs = System.nanoTime();
        ResponseAPDU responseAPDU;
        Future<ResponseAPDU> future = apduExecutor.submit(() -> simulator.transmitCommand(commandAPDU));
        try {
            responseAPDU = future.get(effectiveTimeoutMs, TimeUnit.MILLISECONDS);
        } catch (TimeoutException e) {
            future.cancel(true);
            throw new SimulatorException(ErrorCode.SIMULATOR_UNAVAILABLE,
                    "APDU execution timed out after " + effectiveTimeoutMs + " ms");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            future.cancel(true);
            throw new SimulatorException(ErrorCode.SIMULATOR_INTERNAL_ERROR,
                    "APDU execution interrupted", e.getMessage());
        } catch (ExecutionException e) {
            Throwable cause = e.getCause() != null ? e.getCause() : e;
            throw new SimulatorException(ErrorCode.SIMULATOR_INTERNAL_ERROR,
                    "APDU execution failed inside jCardSim runtime", cause.getMessage());
        }
        long elapsedMs = Math.max(0, (System.nanoTime() - startNs) / 1_000_000L);

        byte[] respBytes = responseAPDU.getBytes();
        byte[] dataBytes = responseAPDU.getData();
        String sw1 = String.format("%02X", responseAPDU.getSW1());
        String sw2 = String.format("%02X", responseAPDU.getSW2());
        String statusWord = sw1 + sw2;

        boolean isSelectSuccess = (commandAPDU.getCLA() == 0x00
                && commandAPDU.getINS() == 0xA4
                && responseAPDU.getSW() == 0x9000);

        return new ApduExecutionResult(
                normalizedCmd,
                HEX.formatHex(respBytes),
                HEX.formatHex(dataBytes),
                sw1,
                sw2,
                statusWord,
                elapsedMs,
                isSelectSuccess
        );
    }

    public void resetCard(CardSimulator simulator) {
        try {
            simulator.reset();
        } catch (Exception e) {
            throw new SimulatorException(ErrorCode.SIMULATOR_INTERNAL_ERROR,
                    "Failed to reset jCardSim runtime", e.getMessage());
        }
    }

    private static String normalizeHex(String hex) {
        if (hex == null) {
            return "";
        }
        return hex.replaceAll("\\s+", "").toUpperCase();
    }

    private byte[] parseHex(String hex) {
        try {
            return HEX.parseHex(hex);
        } catch (IllegalArgumentException e) {
            throw new SimulatorException(ErrorCode.INVALID_APDU, "Invalid HEX string");
        }
    }
}
