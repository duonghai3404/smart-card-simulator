package com.smartcard.simulator;

import com.smartcard.simulator.api.exception.ErrorCode;
import com.smartcard.simulator.api.exception.SimulatorException;
import com.smartcard.simulator.application.SessionManager;
import com.smartcard.simulator.config.SimulatorProperties;
import com.smartcard.simulator.domain.apdu.ApduExecutionResult;
import com.smartcard.simulator.domain.session.SessionStatus;
import com.smartcard.simulator.domain.session.SimulatorSession;
import com.smartcard.simulator.infrastructure.jcardsim.JCardSimAdapter;
import com.smartcard.simulator.infrastructure.registry.InMemorySessionRegistry;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

class SessionManagerTest {

    @TempDir
    Path tempStorageDir;

    private SimulatorProperties properties;
    private SessionManager sessionManager;

    @BeforeEach
    void setUp() {
        properties = new SimulatorProperties();
        properties.getStorage().setLocalDir(tempStorageDir.toString());
        sessionManager = new SessionManager(
                new InMemorySessionRegistry(),
                new JCardSimAdapter(),
                properties
        );
    }

    @Test
    void testSessionLifecycleAndApduTransmission() {
        // 1. Create session
        SimulatorSession session = sessionManager.createSession("card_123", "STUDENT_CARD_V1");
        assertNotNull(session.getSessionId());
        assertEquals(SessionStatus.READY, session.getStatus());

        // 2. Install Applet
        sessionManager.installApplet(session.getSessionId(), "A00000000101", null);
        assertEquals(SessionStatus.APPLET_INSTALLED, session.getStatus());
        assertTrue(session.isAppletInstalled());

        // 3. Select Applet via APDU
        ApduExecutionResult selectResult = sessionManager.transmitApdu(
                session.getSessionId(), "00A4040006A00000000101");
        assertEquals("9000", selectResult.statusWord());
        assertTrue(selectResult.selectSucceeded());
        assertEquals(SessionStatus.ACTIVE, session.getStatus());

        // 4. Initialize Card & Verify PIN via APDU (6-digit PIN)
        ApduExecutionResult initResult = sessionManager.transmitApdu(
                session.getSessionId(),
                "801000001E010102030405060708090A0B0C0D0E0F1005535630303106313233343536");
        assertEquals("9000", initResult.statusWord());

        ApduExecutionResult wrongPin = sessionManager.transmitApdu(
                session.getSessionId(), "802000000706393939393939");
        assertEquals("63C8", wrongPin.statusWord());

        // 5. Reset card (RESET_CARD)
        sessionManager.resetSession(session.getSessionId(), "RESET_CARD");
        assertEquals(SessionStatus.APPLET_INSTALLED, session.getStatus());
        assertFalse(session.isAppletSelected());

        // 6. Recreate
        sessionManager.resetSession(session.getSessionId(), "RECREATE");
        assertEquals(SessionStatus.READY, session.getStatus());
        assertFalse(session.isAppletInstalled());

        // 7. Terminate (idempotent)
        sessionManager.terminateSession(session.getSessionId());
        sessionManager.terminateSession(session.getSessionId());

        SimulatorException ex = assertThrows(SimulatorException.class,
                () -> sessionManager.getSession(session.getSessionId()));
        assertEquals(ErrorCode.SESSION_NOT_FOUND, ex.getErrorCode());
    }

    @Test
    void testCustomAidValidationAndMultiSessionSupport() {
        // Different sessions can use different valid Java Card AIDs or share the same AID
        SimulatorSession s1 = sessionManager.createSession("card_a", "STUDENT_CARD_V1");
        SimulatorSession s2 = sessionManager.createSession("card_b", "STUDENT_CARD_V2");

        sessionManager.installApplet(s1.getSessionId(), "f0 53 53 43 01 01", null);
        assertEquals("F05353430101", s1.getAppletAid());

        // Selecting with the installed custom AID succeeds; selecting another AID fails (jCardSim returns 6999)
        ApduExecutionResult wrongSelect = sessionManager.transmitApdu(
                s1.getSessionId(), "00A4040006A00000000101");
        assertEquals("6999", wrongSelect.statusWord());
        assertFalse(wrongSelect.selectSucceeded());

        ApduExecutionResult okSelect = sessionManager.transmitApdu(
                s1.getSessionId(), "00A4040006F05353430101");
        assertEquals("9000", okSelect.statusWord());
        assertTrue(okSelect.selectSucceeded());

        // Second session can use the same AID or another valid RID category (A, D, E, F)
        sessionManager.installApplet(s2.getSessionId(), "F05353430101", null);
        assertEquals("F05353430101", s2.getAppletAid());

        // Invalid AIDs must be rejected with INVALID_REQUEST
        String[] invalidAids = {
                "F0010203",                          // < 5 bytes
                "F00102030405060708090A0B0C0D0E0F10",// > 16 bytes (17 bytes)
                "F00102030",                         // odd hex length
                "F0010203ZZ",                        // non-hex
                "1234567890",                        // invalid ISO 7816-5 RID category (not A/D/E/F)
                "0000000000"                         // all-zero RID
        };
        for (String badAid : invalidAids) {
            SimulatorSession badSession = sessionManager.createSession("card_bad", "STUDENT_CARD_V1");
            SimulatorException ex = assertThrows(SimulatorException.class,
                    () -> sessionManager.installApplet(badSession.getSessionId(), badAid, null),
                    "Expected rejection for AID: " + badAid);
            assertEquals(ErrorCode.INVALID_REQUEST, ex.getErrorCode());
        }
    }

    @Test
    void testLocalEncryptedPersistenceAcrossManagerRestart() throws Exception {
        String cardId = "card_persist_001";
        SimulatorSession s1 = sessionManager.createSession(cardId, "STUDENT_CARD_V1");
        sessionManager.installApplet(s1.getSessionId(), "F05353430101", null);
        assertEquals("9000", sessionManager.transmitApdu(
                s1.getSessionId(), "00A4040006F05353430101").statusWord());

        // Init (studentId=SV001, PIN=123456), gen keypair, verify PIN, write TLV, sign tx 1, fail 1 PIN
        assertEquals("9000", sessionManager.transmitApdu(
                s1.getSessionId(),
                "801000001E010102030405060708090A0B0C0D0E0F1005535630303106313233343536").statusWord());
        assertEquals("9000", sessionManager.transmitApdu(s1.getSessionId(), "80300000").statusWord());
        assertEquals("9000", sessionManager.transmitApdu(s1.getSessionId(), "802000000706313233343536").statusWord());

        String tlvHex = "0101055356303031020454657374";
        assertEquals("9000", sessionManager.transmitApdu(s1.getSessionId(), "804000000E" + tlvHex).statusWord());

        // Change default PIN 123456 -> 258047 before signing (banking mustChangePin policy)
        assertEquals("9000", sessionManager.transmitApdu(
                s1.getSessionId(), "802100000E0631323334353606323538303437").statusWord());
        assertEquals("9000", sessionManager.transmitApdu(
                s1.getSessionId(), "802000000706323538303437").statusWord());

        String signPayloadHex = "01" + "11".repeat(115);
        ApduExecutionResult sign1 = sessionManager.transmitApdu(
                s1.getSessionId(), "8050000074" + signPayloadHex);
        assertEquals("9000", sign1.statusWord());
        assertTrue(sign1.dataHex().startsWith("00000001"));

        assertEquals("63C8", sessionManager.transmitApdu(
                s1.getSessionId(), "802000000706393939393939").statusWord());

        Path encFile = tempStorageDir.resolve(cardId + ".enc");
        assertTrue(Files.exists(encFile), "Encrypted card snapshot file must exist on disk");
        byte[] cipherBytes = Files.readAllBytes(encFile);
        String rawText = new String(cipherBytes, StandardCharsets.ISO_8859_1);
        assertFalse(rawText.contains("SV001"), "Snapshot on disk must be encrypted");
        assertFalse(rawText.contains("1234"), "PIN must not appear in plaintext on disk");

        // Simulate full service restart with a brand new SessionManager + empty RAM registry
        SessionManager restartedManager = new SessionManager(
                new InMemorySessionRegistry(),
                new JCardSimAdapter(),
                properties
        );

        SimulatorSession restored = restartedManager.createSession(cardId, "STUDENT_CARD_V1");
        assertEquals(SessionStatus.APPLET_INSTALLED, restored.getStatus());
        assertTrue(restored.isAppletInstalled());
        assertEquals("F05353430101", restored.getAppletAid());

        assertEquals("9000", restartedManager.transmitApdu(
                restored.getSessionId(), "00A4040006F05353430101").statusWord());

        // Preserved PIN tries remaining (8 -> 7)
        assertEquals("63C7", restartedManager.transmitApdu(
                restored.getSessionId(), "802000000706383838383838").statusWord());
        assertEquals("9000", restartedManager.transmitApdu(
                restored.getSessionId(), "802000000706323538303437").statusWord());

        // Preserved TLV profile & counter
        ApduExecutionResult getProf = restartedManager.transmitApdu(
                restored.getSessionId(), "80410000C8");
        assertEquals("9000", getProf.statusWord());
        assertEquals(tlvHex, getProf.dataHex());

        ApduExecutionResult sign2 = restartedManager.transmitApdu(
                restored.getSessionId(), "8050000074" + signPayloadHex);
        assertEquals("9000", sign2.statusWord());
        assertTrue(sign2.dataHex().startsWith("00000002"));

        // Re-verify PIN before WRITE_PHOTO because SIGN_TRANSACTION resets PIN (one-shot)
        assertEquals("9000", restartedManager.transmitApdu(
                restored.getSessionId(), "802000000706323538303437").statusWord());

        // Write a 6,000-byte photo in 250-byte chunks (CLA=90 intermediate, 80 final) and verify persistence across restart
        byte[] photo = new byte[6000];
        for (int i = 0; i < photo.length; i++) {
            photo[i] = (byte) ((i * 13 + 7) & 0xFF);
        }
        for (int offset = 0; offset < photo.length; offset += 250) {
            int len = Math.min(250, photo.length - offset);
            boolean isLast = (offset + len) >= photo.length;
            String cla = isLast ? "80" : "90";
            String cmdHex = String.format("%s42%04X%02X", cla, offset, len)
                    + java.util.HexFormat.of().withUpperCase().formatHex(photo, offset, offset + len);
            assertEquals("9000", restartedManager.transmitApdu(restored.getSessionId(), cmdHex).statusWord());
        }

        SessionManager thirdManager = new SessionManager(
                new InMemorySessionRegistry(),
                new JCardSimAdapter(),
                properties
        );
        SimulatorSession restoredWithPhoto = thirdManager.createSession(cardId, "STUDENT_CARD_V1");
        assertEquals("9000", thirdManager.transmitApdu(
                restoredWithPhoto.getSessionId(), "00A4040006F05353430101").statusWord());
        assertEquals("9000", thirdManager.transmitApdu(
                restoredWithPhoto.getSessionId(), "802000000706323538303437").statusWord());

        ApduExecutionResult photoInfo = thirdManager.transmitApdu(
                restoredWithPhoto.getSessionId(), "8044000002");
        assertEquals("9000", photoInfo.statusWord());
        assertEquals("1770", photoInfo.dataHex()); // 6000 = 0x1770

        StringBuilder readPhotoHex = new StringBuilder();
        for (int offset = 0; offset < 6000; offset += 250) {
            int expected = Math.min(250, 6000 - offset);
            String readCmd = String.format("8043%04X%02X", offset, expected);
            ApduExecutionResult chunkResp = thirdManager.transmitApdu(restoredWithPhoto.getSessionId(), readCmd);
            assertEquals("9000", chunkResp.statusWord());
            readPhotoHex.append(chunkResp.dataHex());
        }
        assertEquals(java.util.HexFormat.of().withUpperCase().formatHex(photo), readPhotoHex.toString());

        // RECREATE deletes persisted snapshot so card starts blank again
        thirdManager.resetSession(restoredWithPhoto.getSessionId(), "RECREATE");
        assertFalse(Files.exists(encFile), "RECREATE should remove persisted card snapshot");
    }

    @Test
    void testBlockAndUnblockWithPersistedProfile() {
        String cardId = "card_unblock_test";
        SimulatorSession s1 = sessionManager.createSession(cardId, "STUDENT_CARD_V1");
        sessionManager.installApplet(s1.getSessionId(), "F05353430101", null);
        assertEquals("9000", sessionManager.transmitApdu(s1.getSessionId(), "00A4040006F05353430101").statusWord());
        assertEquals("9000", sessionManager.transmitApdu(
                s1.getSessionId(), "801000001E010102030405060708090A0B0C0D0E0F1005535630303106313233343536").statusWord());
        assertEquals("9000", sessionManager.transmitApdu(s1.getSessionId(), "80300000").statusWord());
        assertEquals("9000", sessionManager.transmitApdu(s1.getSessionId(), "802000000706313233343536").statusWord());
        // Set profile (encrypted on-card with AES)
        assertEquals("9000", sessionManager.transmitApdu(s1.getSessionId(), "80400000080101055356303031").statusWord());
        // Block card
        assertEquals("9000", sessionManager.transmitApdu(s1.getSessionId(), "80600000").statusWord());

        // Simulate restart / idle timeout -> new session restores from .enc
        SessionManager restarted = new SessionManager(
                new InMemorySessionRegistry(), new JCardSimAdapter(), properties);
        SimulatorSession s2 = restarted.createSession(cardId, "STUDENT_CARD_V1");
        assertEquals("9000", restarted.transmitApdu(s2.getSessionId(), "00A4040006F05353430101").statusWord());
        // Unblock card (80 61 00 00) from a brand-new thread (simulating a different Tomcat HTTP worker thread)
        java.util.concurrent.atomic.AtomicReference<Throwable> threadErr = new java.util.concurrent.atomic.AtomicReference<>();
        Thread otherHttpThread = new Thread(() -> {
            try {
                assertEquals("9000", restarted.transmitApdu(s2.getSessionId(), "80610000").statusWord());
                // Without VERIFY_PIN, GET_PROFILE is locked (6982) because DEK is derived from PIN
                assertEquals("6982", restarted.transmitApdu(s2.getSessionId(), "80410000C8").statusWord());
                // Verify PIN to unlock DEK, then read profile back via APDU
                assertEquals("9000", restarted.transmitApdu(s2.getSessionId(), "802000000706313233343536").statusWord());
                assertEquals("0101055356303031", restarted.transmitApdu(s2.getSessionId(), "80410000C8").dataHex());
            } catch (Throwable t) {
                threadErr.set(t);
            }
        });
        otherHttpThread.start();
        try {
            otherHttpThread.join(5000);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            fail(e);
        }
        assertNull(threadErr.get(), () -> "Cross-thread unblock/persist failed: " + threadErr.get());
        // Terminate card (80 62 00 00) & Admin reactivate (80 61 01 00)
        assertEquals("9000", restarted.transmitApdu(s2.getSessionId(), "80620000").statusWord());
        assertEquals("9000", restarted.transmitApdu(s2.getSessionId(), "80610100").statusWord());
    }
}
