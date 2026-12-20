package com.smartcard.applet;

import com.licel.jcardsim.smartcardio.CardSimulator;
import com.licel.jcardsim.utils.AIDUtil;
import javacard.framework.AID;
import org.bouncycastle.jce.ECNamedCurveTable;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.jce.spec.ECNamedCurveParameterSpec;
import org.bouncycastle.jce.spec.ECPublicKeySpec;
import org.bouncycastle.math.ec.ECPoint;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import javax.smartcardio.CommandAPDU;
import javax.smartcardio.ResponseAPDU;
import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Security;
import java.security.Signature;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.*;

class StudentCardAppletTest {

    private static final String APPLET_AID_HEX = "A00000000101";
    private CardSimulator simulator;
    private AID appletAid;

    @BeforeAll
    static void setupSecurity() {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    @BeforeEach
    void setUp() {
        simulator = new CardSimulator();
        appletAid = AIDUtil.create(APPLET_AID_HEX);
        simulator.installApplet(appletAid, StudentCardApplet.class);
        assertTrue(simulator.selectApplet(appletAid));
    }

    @Test
    void testFullLifecycleAndEcdsaSignatureVerification() throws Exception {
        // 1. INITIALIZE_CARD
        byte[] cardId = new byte[16];
        for (int i = 0; i < 16; i++) cardId[i] = (byte) (i + 1);
        byte[] studentId = "SV20260001".getBytes(StandardCharsets.UTF_8);
        byte[] pinBytes = "123456".getBytes(StandardCharsets.UTF_8);

        ByteBuffer initBuf = ByteBuffer.allocate(1 + 16 + 1 + studentId.length + 1 + pinBytes.length);
        initBuf.put((byte) 0x01);
        initBuf.put(cardId);
        initBuf.put((byte) studentId.length);
        initBuf.put(studentId);
        initBuf.put((byte) pinBytes.length);
        initBuf.put(pinBytes);

        ResponseAPDU initResp = simulator.transmitCommand(
                new CommandAPDU(0x80, 0x10, 0x00, 0x00, initBuf.array()));
        assertEquals(0x9000, initResp.getSW());

        // 2. GENERATE_KEY_PAIR
        ResponseAPDU genKeyResp = simulator.transmitCommand(
                new CommandAPDU(0x80, 0x30, 0x00, 0x00));
        assertEquals(0x9000, genKeyResp.getSW());

        // 3. GET_PUBLIC_KEY
        ResponseAPDU pubKeyResp = simulator.transmitCommand(
                new CommandAPDU(0x80, 0x31, 0x00, 0x00, 67));
        assertEquals(0x9000, pubKeyResp.getSW());
        byte[] pubData = pubKeyResp.getData();
        assertEquals(67, pubData.length);
        assertEquals(0x01, pubData[0]); // ECDSA P-256
        assertEquals(65, pubData[1]);   // Uncompressed 65B
        byte[] rawPubKey = Arrays.copyOfRange(pubData, 2, 67);
        assertEquals(0x04, rawPubKey[0]);

        // 4. VERIFY_PIN (Wrong first, then right)
        ResponseAPDU wrongPinResp = simulator.transmitCommand(
                new CommandAPDU(0x80, 0x20, 0x00, 0x00, encodePinPayload("999999")));
        assertEquals(0x63C8, wrongPinResp.getSW());

        ResponseAPDU okPinResp = simulator.transmitCommand(
                new CommandAPDU(0x80, 0x20, 0x00, 0x00, encodePinPayload("123456")));
        assertEquals(0x9000, okPinResp.getSW());

        // 4b. Default PIN must be changed before SIGN_TRANSACTION (9A0D), weak PIN rejected (9A06)
        byte[] rawPayload = new byte[116];
        rawPayload[0] = 0x01; // protoVer
        for (int i = 1; i < 116; i++) rawPayload[i] = (byte) (i & 0xFF);
        assertEquals(CardConstants.SW_PIN_CHANGE_REQUIRED & 0xFFFF, simulator.transmitCommand(
                new CommandAPDU(0x80, 0x50, 0x00, 0x00, rawPayload, 69)).getSW());

        // Change default PIN 123456 -> 258047, then verify new PIN
        byte[] changePinData = new byte[14];
        System.arraycopy(encodePinPayload("123456"), 0, changePinData, 0, 7);
        System.arraycopy(encodePinPayload("258047"), 0, changePinData, 7, 7);
        assertEquals(0x9000, simulator.transmitCommand(
                new CommandAPDU(0x80, 0x21, 0x00, 0x00, changePinData)).getSW());
        assertEquals(0x9000, simulator.transmitCommand(
                new CommandAPDU(0x80, 0x20, 0x00, 0x00, encodePinPayload("258047"))).getSW());

        // 5. SIGN_TRANSACTION (116 bytes payload)
        ResponseAPDU signResp = simulator.transmitCommand(
                new CommandAPDU(0x80, 0x50, 0x00, 0x00, rawPayload, 69));
        assertEquals(0x9000, signResp.getSW());

        // One-shot PIN: immediate second SIGN_TRANSACTION without VERIFY_PIN must return 6982
        assertEquals(CardConstants.SW_SECURITY_STATUS_NOT_SATISFIED & 0xFFFF, simulator.transmitCommand(
                new CommandAPDU(0x80, 0x50, 0x00, 0x00, rawPayload, 69)).getSW());
        byte[] signData = signResp.getData();
        assertEquals(69, signData.length);

        byte[] counter = Arrays.copyOfRange(signData, 0, 4);
        assertArrayEquals(new byte[]{0, 0, 0, 1}, counter);
        assertEquals(64, signData[4]);
        byte[] signatureBytes = Arrays.copyOfRange(signData, 5, 69);

        // 6. Verify ECDSA P-256 signature on Host using BouncyCastle
        byte[] fullSignedPayload = new byte[120];
        System.arraycopy(rawPayload, 0, fullSignedPayload, 0, 116);
        System.arraycopy(counter, 0, fullSignedPayload, 116, 4);

        ECNamedCurveParameterSpec spec = ECNamedCurveTable.getParameterSpec("secp256r1");
        ECPoint point = spec.getCurve().decodePoint(rawPubKey);
        ECPublicKeySpec pubSpec = new ECPublicKeySpec(point, spec);
        KeyFactory kf = KeyFactory.getInstance("EC", "BC");
        PublicKey ecPublicKey = kf.generatePublic(pubSpec);

        Signature verifier = Signature.getInstance("SHA256withPLAIN-ECDSA", "BC");
        verifier.initVerify(ecPublicKey);
        verifier.update(fullSignedPayload);
        assertTrue(verifier.verify(signatureBytes), "ECDSA signature must verify against 120-byte canonical payload");
    }

    private ResponseAPDU initializeTestCard(String studentCode, String initialPin) {
        byte[] cardId = new byte[16];
        for (int i = 0; i < 16; i++) cardId[i] = (byte) (i + 1);
        byte[] studentId = studentCode.getBytes(StandardCharsets.UTF_8);
        byte[] pinBytes = initialPin.getBytes(StandardCharsets.UTF_8);

        ByteBuffer initBuf = ByteBuffer.allocate(1 + 16 + 1 + studentId.length + 1 + pinBytes.length);
        initBuf.put((byte) 0x01);
        initBuf.put(cardId);
        initBuf.put((byte) studentId.length);
        initBuf.put(studentId);
        initBuf.put((byte) pinBytes.length);
        initBuf.put(pinBytes);

        return simulator.transmitCommand(
                new CommandAPDU(0x80, 0x10, 0x00, 0x00, initBuf.array()));
    }

    private byte[] encodePinPayload(String pin) {
        byte[] pinBytes = pin.getBytes(StandardCharsets.UTF_8);
        byte[] payload = new byte[1 + pinBytes.length];
        payload[0] = (byte) pinBytes.length;
        System.arraycopy(pinBytes, 0, payload, 1, pinBytes.length);
        return payload;
    }

    @Test
    void testPinCreateVerifyAndBlockAfterNineWrongAttempts() {
        // 4-digit PIN rejected (must be fixed 6 digits)
        assertEquals(CardConstants.SW_INVALID_PIN_FORMAT & 0xFFFF, initializeTestCard("SV20260002", "1234").getSW());
        assertEquals(0x9000, initializeTestCard("SV20260002", "123456").getSW());

        // Verify correct PIN -> 9000
        assertEquals(0x9000, simulator.transmitCommand(
                new CommandAPDU(0x80, 0x20, 0x00, 0x00, encodePinPayload("123456"))).getSW());

        // Wrong PIN 9 times -> 63C8..63C1, then 6983 (blocked)
        for (int remaining = 8; remaining >= 1; remaining--) {
            assertEquals(0x63C0 | remaining, simulator.transmitCommand(
                    new CommandAPDU(0x80, 0x20, 0x00, 0x00, encodePinPayload("999999"))).getSW());
        }
        assertEquals(0x6983, simulator.transmitCommand(
                new CommandAPDU(0x80, 0x20, 0x00, 0x00, encodePinPayload("777777"))).getSW());

        // Subsequent verify even with correct PIN -> still 6983
        assertEquals(0x6983, simulator.transmitCommand(
                new CommandAPDU(0x80, 0x20, 0x00, 0x00, encodePinPayload("123456"))).getSW());

        // Card status reflects STATE_BLOCKED (0x03) and locked=1
        ResponseAPDU statusResp = simulator.transmitCommand(new CommandAPDU(0x80, 0x12, 0x00, 0x00, 6));
        assertEquals(0x9000, statusResp.getSW());
        assertEquals(CardConstants.STATE_BLOCKED, statusResp.getData()[0]);
        assertEquals(1, statusResp.getData()[1]);
    }

    @Test
    void testChangePinAndCardStateValidation() {
        byte[] oldAndNew = new byte[14];
        System.arraycopy(encodePinPayload("123456"), 0, oldAndNew, 0, 7);
        System.arraycopy(encodePinPayload("258047"), 0, oldAndNew, 7, 7);

        // Uninitialized card cannot change PIN
        assertEquals(CardConstants.SW_CARD_NOT_INITIALIZED & 0xFFFF, simulator.transmitCommand(
                new CommandAPDU(0x80, 0x21, 0x00, 0x00, oldAndNew)).getSW());

        assertEquals(0x9000, initializeTestCard("SV20260003", "123456").getSW());

        // GET_PIN_STATUS shows mustChangePin == 1 right after INITIALIZE_CARD
        ResponseAPDU pinStatusBefore = simulator.transmitCommand(new CommandAPDU(0x80, 0x22, 0x00, 0x00, 5));
        assertEquals(0x9000, pinStatusBefore.getSW());
        assertEquals(5, pinStatusBefore.getData().length);
        assertEquals(1, pinStatusBefore.getData()[4]);

        // Weak / non-6-digit PINs rejected -> 9A06
        for (String weak : new String[]{"234567", "111111", "654321", "12ab56", "2580"}) {
            byte[] pNew = encodePinPayload(weak);
            byte[] weakPayload = new byte[7 + pNew.length];
            System.arraycopy(encodePinPayload("123456"), 0, weakPayload, 0, 7);
            System.arraycopy(pNew, 0, weakPayload, 7, pNew.length);
            assertEquals(CardConstants.SW_INVALID_PIN_FORMAT & 0xFFFF, simulator.transmitCommand(
                    new CommandAPDU(0x80, 0x21, 0x00, 0x00, weakPayload)).getSW());
        }

        // Wrong old PIN -> 63C8
        byte[] wrongOld = new byte[14];
        System.arraycopy(encodePinPayload("000000"), 0, wrongOld, 0, 7);
        System.arraycopy(encodePinPayload("258047"), 0, wrongOld, 7, 7);
        assertEquals(0x63C8, simulator.transmitCommand(
                new CommandAPDU(0x80, 0x21, 0x00, 0x00, wrongOld)).getSW());

        // Valid change PIN 123456 -> 258047 clears mustChangePin
        assertEquals(0x9000, simulator.transmitCommand(
                new CommandAPDU(0x80, 0x21, 0x00, 0x00, oldAndNew)).getSW());
        ResponseAPDU pinStatusAfter = simulator.transmitCommand(new CommandAPDU(0x80, 0x22, 0x00, 0x00, 5));
        assertEquals(0, pinStatusAfter.getData()[4]);

        // Old PIN fails, new PIN succeeds
        assertEquals(0x63C8, simulator.transmitCommand(
                new CommandAPDU(0x80, 0x20, 0x00, 0x00, encodePinPayload("123456"))).getSW());
        assertEquals(0x9000, simulator.transmitCommand(
                new CommandAPDU(0x80, 0x20, 0x00, 0x00, encodePinPayload("258047"))).getSW());

        // Block card via 9 wrong PINs, then CHANGE_PIN must return 6983
        for (int remaining = 8; remaining >= 1; remaining--) {
            assertEquals(0x63C0 | remaining, simulator.transmitCommand(
                    new CommandAPDU(0x80, 0x20, 0x00, 0x00, encodePinPayload("111111"))).getSW());
        }
        assertEquals(0x6983, simulator.transmitCommand(
                new CommandAPDU(0x80, 0x20, 0x00, 0x00, encodePinPayload("333333"))).getSW());
        assertEquals(0x6983, simulator.transmitCommand(
                new CommandAPDU(0x80, 0x21, 0x00, 0x00, oldAndNew)).getSW());
    }

    private byte[] encodeProfileTlv(String studentCode, String fullName, String major) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(CardConstants.PROFILE_SCHEMA_VERSION);
        writeTlvField(out, CardConstants.PROFILE_TAG_STUDENT_CODE, studentCode);
        writeTlvField(out, CardConstants.PROFILE_TAG_FULL_NAME, fullName);
        writeTlvField(out, CardConstants.PROFILE_TAG_MAJOR, major);
        return out.toByteArray();
    }

    private void writeTlvField(ByteArrayOutputStream out, byte tag, String value) {
        byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
        out.write(tag);
        out.write(bytes.length);
        out.writeBytes(bytes);
    }

    @Test
    void testSetAndGetStudentProfile() {
        assertEquals(0x9000, initializeTestCard("SV20260004", "123456").getSW());

        byte[] profileBytes = encodeProfileTlv("SV20260004", "Nguyễn Văn A", "CNTT");

        // Writing and reading profile both require PIN verification (PIN-derived key K)
        assertEquals(0x6982, simulator.transmitCommand(
                new CommandAPDU(0x80, 0x40, 0x00, 0x00, profileBytes)).getSW());
        assertEquals(0x6982, simulator.transmitCommand(
                new CommandAPDU(0x80, 0x41, 0x00, 0x00, 255)).getSW());

        // Verify PIN
        assertEquals(0x9000, simulator.transmitCommand(
                new CommandAPDU(0x80, 0x20, 0x00, 0x00, encodePinPayload("123456"))).getSW());

        // Reading before setting profile -> SW_PROFILE_NOT_INIT (0x9A09)
        assertEquals(CardConstants.SW_PROFILE_NOT_INIT & 0xFFFF, simulator.transmitCommand(
                new CommandAPDU(0x80, 0x41, 0x00, 0x00, 255)).getSW());

        // Unstructured raw JSON or malformed TLV must be rejected with 6A80 (SW_WRONG_DATA)
        assertEquals(CardConstants.SW_WRONG_DATA & 0xFFFF, simulator.transmitCommand(
                new CommandAPDU(0x80, 0x40, 0x00, 0x00, "{\"name\":\"raw\"}".getBytes(StandardCharsets.UTF_8))).getSW());
        assertEquals(CardConstants.SW_WRONG_DATA & 0xFFFF, simulator.transmitCommand(
                new CommandAPDU(0x80, 0x40, 0x00, 0x00, new byte[]{0x02, 0x01, 0x02, 0x41, 0x42})).getSW()); // wrong version
        assertEquals(CardConstants.SW_WRONG_DATA & 0xFFFF, simulator.transmitCommand(
                new CommandAPDU(0x80, 0x40, 0x00, 0x00, new byte[]{0x01, 0x7F, 0x01, 0x41})).getSW()); // unsupported tag
        assertEquals(CardConstants.SW_WRONG_DATA & 0xFFFF, simulator.transmitCommand(
                new CommandAPDU(0x80, 0x40, 0x00, 0x00, new byte[]{0x01, 0x01, 0x05, 0x41})).getSW()); // truncated length

        // Write and read back structured TLV profile
        assertEquals(0x9000, simulator.transmitCommand(
                new CommandAPDU(0x80, 0x40, 0x00, 0x00, profileBytes)).getSW());

        ResponseAPDU getResp = simulator.transmitCommand(
                new CommandAPDU(0x80, 0x41, 0x00, 0x00, profileBytes.length));
        assertEquals(0x9000, getResp.getSW());
        assertArrayEquals(profileBytes, getResp.getData());
    }

    @Test
    void testChunkedSetAndGetLargeTlvProfile() {
        assertEquals(0x9000, initializeTestCard("SV20260005", "123456").getSW());
        assertEquals(0x9000, simulator.transmitCommand(
                new CommandAPDU(0x80, 0x20, 0x00, 0x00, encodePinPayload("123456"))).getSW());

        // Build TLV profile > 255 bytes (total ~490 bytes across 3 chunks of 200 bytes)
        ByteArrayOutputStream tlvOut = new ByteArrayOutputStream();
        tlvOut.write(CardConstants.PROFILE_SCHEMA_VERSION);
        writeTlvField(tlvOut, CardConstants.PROFILE_TAG_STUDENT_CODE, "SV20260005");
        writeTlvField(tlvOut, CardConstants.PROFILE_TAG_FULL_NAME, "N".repeat(180));
        writeTlvField(tlvOut, CardConstants.PROFILE_TAG_EMAIL, "sv20260005@students.demo.invalid");
        writeTlvField(tlvOut, CardConstants.PROFILE_TAG_FACULTY, "F".repeat(120));
        writeTlvField(tlvOut, CardConstants.PROFILE_TAG_MAJOR, "M".repeat(120));
        writeTlvField(tlvOut, CardConstants.PROFILE_TAG_CLASS_NAME, "KTPM26-01");
        writeTlvField(tlvOut, CardConstants.PROFILE_TAG_ACADEMIC_YEAR, "2026-2030");
        writeTlvField(tlvOut, CardConstants.PROFILE_TAG_CARD_SERIAL, "SN20260000000001");
        byte[] largeProfile = tlvOut.toByteArray();
        assertTrue(largeProfile.length > 255, "Expected large profile > 255 bytes");

        // Send in 200-byte chunks using CLA=0x90 for intermediate chunks and CLA=0x80 for final chunk
        int chunkSize = CardConstants.PROFILE_CHUNK_SIZE;
        for (int offset = 0; offset < largeProfile.length; offset += chunkSize) {
            int end = Math.min(largeProfile.length, offset + chunkSize);
            byte[] chunk = Arrays.copyOfRange(largeProfile, offset, end);
            boolean isLast = (end == largeProfile.length);
            int cla = isLast ? 0x80 : 0x90;
            ResponseAPDU writeResp = simulator.transmitCommand(new CommandAPDU(cla, 0x40, 0x00, 0x00, chunk));
            assertEquals(0x9000, writeResp.getSW());
        }

        // Read back in chunks using P1/P2 16-bit offset
        ByteArrayOutputStream readBack = new ByteArrayOutputStream();
        int readOffset = 0;
        while (true) {
            int p1 = (readOffset >> 8) & 0xFF;
            int p2 = readOffset & 0xFF;
            ResponseAPDU readResp = simulator.transmitCommand(
                    new CommandAPDU(0x80, 0x41, p1, p2, chunkSize));
            assertEquals(0x9000, readResp.getSW());
            byte[] part = readResp.getData();
            readBack.writeBytes(part);
            if (part.length < chunkSize) {
                break;
            }
            readOffset += part.length;
        }
        assertArrayEquals(largeProfile, readBack.toByteArray());

        // Malformed final chained TLV must fail with 6A80 and preserve previous valid profile
        byte[] badChunk1 = new byte[]{0x01, 0x01, 0x02}; // truncated
        byte[] badChunk2 = new byte[]{0x41};             // missing 1 byte
        assertEquals(0x9000, simulator.transmitCommand(
                new CommandAPDU(0x90, 0x40, 0x00, 0x00, badChunk1)).getSW());
        assertEquals(CardConstants.SW_WRONG_DATA & 0xFFFF, simulator.transmitCommand(
                new CommandAPDU(0x80, 0x40, 0x00, 0x00, badChunk2)).getSW());

        // Oversized (> 1024 bytes) chained write must fail with 6700
        byte[] bigChunk = new byte[220];
        for (int i = 0; i < 4; i++) {
            assertEquals(0x9000, simulator.transmitCommand(
                    new CommandAPDU(0x90, 0x40, 0x00, 0x00, bigChunk)).getSW());
        }
        assertEquals(0x6700, simulator.transmitCommand(
                new CommandAPDU(0x80, 0x40, 0x00, 0x00, bigChunk)).getSW());
    }

    @Test
    void testExportAndRestoreSnapshotPreservesKeysCounterProfileAndPinState() throws Exception {
        CardSimulator sim1 = new CardSimulator();
        AID customAid = AIDUtil.create("F05353430101");
        AppletLifecycleHook.beginCapture();
        sim1.installApplet(customAid, StudentCardApplet.class);
        StudentCardApplet applet1 = AppletLifecycleHook.finishCapture();
        assertNotNull(applet1);
        assertTrue(sim1.selectApplet(customAid));

        // Initialize with PIN 1234, generate key pair, verify PIN, write TLV profile, sign 1st tx
        byte[] cardId = new byte[16];
        for (int i = 0; i < 16; i++) cardId[i] = (byte) (i + 1);
        byte[] studentId = "SV20260099".getBytes(StandardCharsets.UTF_8);
        byte[] pinBytes = "123456".getBytes(StandardCharsets.UTF_8);
        ByteBuffer initBuf = ByteBuffer.allocate(1 + 16 + 1 + studentId.length + 1 + pinBytes.length);
        initBuf.put((byte) 0x01).put(cardId).put((byte) studentId.length).put(studentId)
                .put((byte) pinBytes.length).put(pinBytes);
        assertEquals(0x9000, sim1.transmitCommand(new CommandAPDU(0x80, 0x10, 0x00, 0x00, initBuf.array())).getSW());
        assertEquals(0x9000, sim1.transmitCommand(new CommandAPDU(0x80, 0x30, 0x00, 0x00)).getSW());

        byte[] rawPubKey = Arrays.copyOfRange(
                sim1.transmitCommand(new CommandAPDU(0x80, 0x31, 0x00, 0x00, 67)).getData(), 2, 67);
        assertEquals(0x9000, sim1.transmitCommand(new CommandAPDU(0x80, 0x20, 0x00, 0x00, encodePinPayload("123456"))).getSW());

        byte[] tlv = encodeProfileTlv("SV20260099", "Trần Thị B", "KTPM");
        assertEquals(0x9000, sim1.transmitCommand(new CommandAPDU(0x80, 0x40, 0x00, 0x00, tlv)).getSW());

        // Change default PIN 123456 -> 258047 so SIGN_TRANSACTION is allowed
        byte[] chPin = new byte[14];
        System.arraycopy(encodePinPayload("123456"), 0, chPin, 0, 7);
        System.arraycopy(encodePinPayload("258047"), 0, chPin, 7, 7);
        assertEquals(0x9000, sim1.transmitCommand(new CommandAPDU(0x80, 0x21, 0x00, 0x00, chPin)).getSW());
        assertEquals(0x9000, sim1.transmitCommand(new CommandAPDU(0x80, 0x20, 0x00, 0x00, encodePinPayload("258047"))).getSW());

        byte[] payload1 = new byte[116];
        payload1[0] = 0x01;
        ResponseAPDU sign1 = sim1.transmitCommand(new CommandAPDU(0x80, 0x50, 0x00, 0x00, payload1, 69));
        assertEquals(0x9000, sign1.getSW());
        assertArrayEquals(new byte[]{0, 0, 0, 1}, Arrays.copyOfRange(sign1.getData(), 0, 4));

        // 1 wrong PIN attempt -> triesRemaining becomes 8
        assertEquals(0x63C8, sim1.transmitCommand(new CommandAPDU(0x80, 0x20, 0x00, 0x00, encodePinPayload("999999"))).getSW());

        CardSnapshot snapshot = applet1.exportSnapshot("F05353430101");

        // Restore into a brand new CardSimulator & applet instance
        CardSimulator sim2 = new CardSimulator();
        AppletLifecycleHook.beginCapture();
        sim2.installApplet(customAid, StudentCardApplet.class);
        StudentCardApplet applet2 = AppletLifecycleHook.finishCapture();
        assertNotNull(applet2);
        applet2.restoreSnapshot(snapshot);
        assertTrue(sim2.selectApplet(customAid));

        // Wrong PIN should now report 63C7 (triesRemaining preserved at 8 -> 7)
        assertEquals(0x63C7, sim2.transmitCommand(new CommandAPDU(0x80, 0x20, 0x00, 0x00, encodePinPayload("888888"))).getSW());
        // Correct PIN works
        assertEquals(0x9000, sim2.transmitCommand(new CommandAPDU(0x80, 0x20, 0x00, 0x00, encodePinPayload("258047"))).getSW());

        // Profile & counter preserved
        ResponseAPDU getProf = sim2.transmitCommand(new CommandAPDU(0x80, 0x41, 0x00, 0x00, tlv.length));
        assertEquals(0x9000, getProf.getSW());
        assertArrayEquals(tlv, getProf.getData());

        ResponseAPDU getCtr = sim2.transmitCommand(new CommandAPDU(0x80, 0x32, 0x00, 0x00, 4));
        assertArrayEquals(new byte[]{0, 0, 0, 1}, getCtr.getData());

        // Signing after restore increments counter to 2 and verifies with original public key
        ResponseAPDU sign2 = sim2.transmitCommand(new CommandAPDU(0x80, 0x50, 0x00, 0x00, payload1, 69));
        assertEquals(0x9000, sign2.getSW());
        byte[] ctr2 = Arrays.copyOfRange(sign2.getData(), 0, 4);
        assertArrayEquals(new byte[]{0, 0, 0, 2}, ctr2);
        byte[] sig2 = Arrays.copyOfRange(sign2.getData(), 5, 69);

        byte[] fullPayload2 = new byte[120];
        System.arraycopy(payload1, 0, fullPayload2, 0, 116);
        System.arraycopy(ctr2, 0, fullPayload2, 116, 4);

        ECNamedCurveParameterSpec spec = ECNamedCurveTable.getParameterSpec("secp256r1");
        PublicKey ecPublicKey = KeyFactory.getInstance("EC", "BC")
                .generatePublic(new ECPublicKeySpec(spec.getCurve().decodePoint(rawPubKey), spec));
        Signature verifier = Signature.getInstance("SHA256withPLAIN-ECDSA", "BC");
        verifier.initVerify(ecPublicKey);
        verifier.update(fullPayload2);
        assertTrue(verifier.verify(sig2), "Signature generated after snapshot restore must verify with original public key");
    }

    @Test
    void testPhotoWriteReadOverwriteAndClearWithChunking() throws Exception {
        // Initialize card and verify PIN
        byte[] cardId = new byte[16];
        for (int i = 0; i < 16; i++) cardId[i] = (byte) (i + 1);
        byte[] studentId = "SV20260123".getBytes(StandardCharsets.UTF_8);
        byte[] pinBytes = "123456".getBytes(StandardCharsets.UTF_8);

        ByteBuffer initBuf = ByteBuffer.allocate(1 + 16 + 1 + studentId.length + 1 + pinBytes.length);
        initBuf.put((byte) 0x01).put(cardId).put((byte) studentId.length).put(studentId)
                .put((byte) pinBytes.length).put(pinBytes);
        assertEquals(0x9000, simulator.transmitCommand(new CommandAPDU(0x80, 0x10, 0x00, 0x00, initBuf.array())).getSW());

        // Writing/clearing photo requires PIN verification, while reading photo info/data does not require PIN
        assertEquals(0x6982, simulator.transmitCommand(
                new CommandAPDU(0x80, 0x42, 0x00, 0x00, new byte[]{1, 2, 3, 4})).getSW());
        assertEquals(0x6982, simulator.transmitCommand(
                new CommandAPDU(0x80, 0x45, 0x00, 0x00)).getSW());

        // Before writing photo, GET_PHOTO_INFO returns 0 publicly, while READ_PHOTO requires PIN (0x6982)
        ResponseAPDU emptyInfo = simulator.transmitCommand(new CommandAPDU(0x80, 0x44, 0x00, 0x00, 2));
        assertEquals(0x9000, emptyInfo.getSW());
        assertArrayEquals(new byte[]{0x00, 0x00}, emptyInfo.getData());
        assertEquals(0x6982, simulator.transmitCommand(new CommandAPDU(0x80, 0x43, 0x00, 0x00, 250)).getSW());

        assertEquals(0x9000, simulator.transmitCommand(new CommandAPDU(0x80, 0x20, 0x00, 0x00, encodePinPayload("123456"))).getSW());
        assertEquals(0x9A0C, simulator.transmitCommand(new CommandAPDU(0x80, 0x43, 0x00, 0x00, 250)).getSW());

        // Write a 9,500-byte simulated JPEG photo in 250-byte chunks (CLA=0x90 intermediate, 0x80 final)
        byte[] largePhoto = new byte[9500];
        largePhoto[0] = (byte) 0xFF;
        largePhoto[1] = (byte) 0xD8;
        for (int i = 2; i < largePhoto.length - 2; i++) {
            largePhoto[i] = (byte) ((i * 31) & 0xFF);
        }
        largePhoto[largePhoto.length - 2] = (byte) 0xFF;
        largePhoto[largePhoto.length - 1] = (byte) 0xD9;

        writePhotoInChunks(simulator, largePhoto, 250);

        // Re-select applet (resets PIN validation & clears transient K) -> READ_PHOTO rejected with 0x6982
        assertTrue(simulator.selectApplet(appletAid));
        assertEquals(0x6982, simulator.transmitCommand(new CommandAPDU(0x80, 0x43, 0x00, 0x00, 250)).getSW());

        // Re-verify PIN to unlock DEK, then READ_PHOTO decrypts cleanly
        assertEquals(0x9000, simulator.transmitCommand(new CommandAPDU(0x80, 0x20, 0x00, 0x00, encodePinPayload("123456"))).getSW());
        byte[] readBack = readFullPhoto(simulator, 250);
        assertArrayEquals(largePhoto, readBack);

        // Overwrite with a smaller 600-byte photo -> length shrinks, no stale tail bytes
        byte[] smallPhoto = new byte[600];
        for (int i = 0; i < smallPhoto.length; i++) {
            smallPhoto[i] = (byte) (0xA0 + (i % 16));
        }
        writePhotoInChunks(simulator, smallPhoto, 250);
        assertArrayEquals(smallPhoto, readFullPhoto(simulator, 250));

        // Exceeding PHOTO_MAX_LENGTH (15360) must fail with 6700
        assertEquals(0x6700, simulator.transmitCommand(
                new CommandAPDU(0x80, 0x42, (15300 >> 8) & 0xFF, 15300 & 0xFF, new byte[100])).getSW());

        // Clear photo
        assertEquals(0x9000, simulator.transmitCommand(new CommandAPDU(0x80, 0x45, 0x00, 0x00)).getSW());
        ResponseAPDU clearedInfo = simulator.transmitCommand(new CommandAPDU(0x80, 0x44, 0x00, 0x00, 2));
        assertArrayEquals(new byte[]{0x00, 0x00}, clearedInfo.getData());
        assertEquals(0x9A0C, simulator.transmitCommand(new CommandAPDU(0x80, 0x43, 0x00, 0x00, 250)).getSW());
    }

    @Test
    void testBlockUnblockAndTerminateCard() {
        assertEquals(0x9000, initializeTestCard("SV20260777", "123456").getSW());
        assertEquals(0x9000, simulator.transmitCommand(new CommandAPDU(0x80, 0x30, 0x00, 0x00)).getSW());

        // Lock PIN via 9 wrong attempts -> 6983 and state BLOCKED
        for (int remaining = 8; remaining >= 1; remaining--) {
            assertEquals(0x63C0 | remaining, simulator.transmitCommand(
                    new CommandAPDU(0x80, 0x20, 0x00, 0x00, encodePinPayload("999999"))).getSW());
        }
        assertEquals(0x6983, simulator.transmitCommand(new CommandAPDU(0x80, 0x20, 0x00, 0x00, encodePinPayload("999999"))).getSW());

        // UNBLOCK_CARD (80 61 00 00) restores tries=9 & STATE_ACTIVE
        assertEquals(0x9000, simulator.transmitCommand(new CommandAPDU(0x80, 0x61, 0x00, 0x00)).getSW());
        assertEquals(0x9000, simulator.transmitCommand(new CommandAPDU(0x80, 0x20, 0x00, 0x00, encodePinPayload("123456"))).getSW());

        // BLOCK_CARD (80 60 00 00) blocks card -> 9A02 on profile read
        assertEquals(0x9000, simulator.transmitCommand(new CommandAPDU(0x80, 0x60, 0x00, 0x00)).getSW());
        assertEquals(CardConstants.SW_CARD_BLOCKED & 0xFFFF,
                simulator.transmitCommand(new CommandAPDU(0x80, 0x44, 0x00, 0x00, 2)).getSW());

        // UNBLOCK_CARD restores again
        assertEquals(0x9000, simulator.transmitCommand(new CommandAPDU(0x80, 0x61, 0x00, 0x00)).getSW());
        assertEquals(0x9000, simulator.transmitCommand(new CommandAPDU(0x80, 0x44, 0x00, 0x00, 2)).getSW());

        // TERMINATE_CARD (80 62 00 00) permanently terminates -> 9A03
        assertEquals(0x9000, simulator.transmitCommand(new CommandAPDU(0x80, 0x62, 0x00, 0x00)).getSW());
        assertEquals(CardConstants.SW_CARD_TERMINATED & 0xFFFF,
                simulator.transmitCommand(new CommandAPDU(0x80, 0x61, 0x00, 0x00)).getSW());
    }

    @Test
    void testGetCardCapabilitiesAndProfileStatusFlag() {
        assertEquals(0x9000, initializeTestCard("SV20260099", "123456").getSW());

        // GET_CARD_CAPABILITIES (80 51 00 00 09)
        ResponseAPDU capResp = simulator.transmitCommand(new CommandAPDU(0x80, 0x51, 0x00, 0x00, 9));
        assertEquals(0x9000, capResp.getSW());
        byte[] cap = capResp.getData();
        assertEquals(9, cap.length);
        assertEquals(CardConstants.PROTOCOL_VERSION, cap[0]);
        assertEquals(CardConstants.APPLET_VERSION_MAJOR, cap[1]);
        assertEquals(CardConstants.APPLET_VERSION_MINOR, cap[2]);
        short flags = (short) (((cap[3] & 0xFF) << 8) | (cap[4] & 0xFF));
        assertTrue((flags & CardConstants.CAP_ECDSA_P256) != 0);
        assertTrue((flags & CardConstants.CAP_AES) != 0);
        assertTrue((flags & CardConstants.CAP_SHA256) != 0);
        assertTrue((flags & CardConstants.CAP_TRANSACTION_COUNTER) != 0);
        assertEquals(255, ((cap[5] & 0xFF) << 8) | (cap[6] & 0xFF));
        assertEquals(255, ((cap[7] & 0xFF) << 8) | (cap[8] & 0xFF));

        // GET_CARD_STATUS before profile -> profileInitialized == 0
        ResponseAPDU statusBefore = simulator.transmitCommand(new CommandAPDU(0x80, 0x12, 0x00, 0x00, 6));
        assertEquals(0x9000, statusBefore.getSW());
        assertEquals(0, statusBefore.getData()[5]);

        // Verify PIN + SET_PROFILE -> profileInitialized == 1
        assertEquals(0x9000, simulator.transmitCommand(
                new CommandAPDU(0x80, 0x20, 0x00, 0x00, encodePinPayload("123456"))).getSW());
        byte[] tlv = new byte[]{0x01, 0x01, 0x03, 'S', 'V', '1'};
        assertEquals(0x9000, simulator.transmitCommand(
                new CommandAPDU(0x80, 0x40, 0x00, 0x00, tlv)).getSW());

        ResponseAPDU statusAfter = simulator.transmitCommand(new CommandAPDU(0x80, 0x12, 0x00, 0x00, 6));
        assertEquals(0x9000, statusAfter.getSW());
        assertEquals(1, statusAfter.getData()[5]);
    }

    @Test
    void testCounterOverflowReturns9A08() {
        AppletLifecycleHook.beginCapture();
        CardSimulator sim = new CardSimulator();
        try {
            sim.installApplet(appletAid, StudentCardApplet.class);
            StudentCardApplet instance = AppletLifecycleHook.finishCapture();
            assertNotNull(instance);

            byte[] cardId = new byte[16];
            byte[] maxCounter = new byte[]{(byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF};
            CardSnapshot maxedSnapshot = new CardSnapshot(
                    APPLET_AID_HEX,
                    CardConstants.STATE_ACTIVE,
                    cardId,
                    "SV001".getBytes(StandardCharsets.UTF_8),
                    new byte[0],
                    maxCounter,
                    true,
                    new byte[0],
                    new byte[0],
                    "123456".getBytes(StandardCharsets.UTF_8),
                    (byte) 9
            );
            instance.restoreSnapshot(maxedSnapshot);
            assertTrue(sim.selectApplet(appletAid));
            assertEquals(0x9000, sim.transmitCommand(
                    new CommandAPDU(0x80, 0x20, 0x00, 0x00, encodePinPayload("123456"))).getSW());

            ResponseAPDU signResp = sim.transmitCommand(
                    new CommandAPDU(0x80, 0x50, 0x00, 0x00, new byte[116], 69));
            assertEquals(CardConstants.SW_COUNTER_OVERFLOW & 0xFFFF, signResp.getSW());
        } finally {
            AppletLifecycleHook.clear();
        }
    }

    @Test
    void testOnCardAesEncryptionRoundTripAndTamperDetection() {
        com.smartcard.applet.manager.CryptoManager crypto = new com.smartcard.applet.manager.CryptoManager();
        assertTrue(crypto.isAesAvailable(), "AES-128-CBC + SHA-256 MAC must be available in jCardSim");

        byte[] pin = "246810".getBytes(StandardCharsets.UTF_8);
        byte[] cardId = "CNTT202612200001".getBytes(StandardCharsets.US_ASCII);
        byte[] plain = "Nguyen Van A - SV20260001".getBytes(StandardCharsets.UTF_8);
        byte[] cipher = new byte[plain.length + com.smartcard.applet.manager.CryptoManager.ENCRYPTION_OVERHEAD];
        byte[] work = new byte[plain.length + 32];

        // Before initFromPin / unlockWithPin -> SW_SECURITY_STATUS_NOT_SATISFIED (0x6982)
        javacard.framework.ISOException lockedEx = assertThrows(javacard.framework.ISOException.class,
                () -> crypto.encrypt(plain, (short) 0, (short) plain.length, cipher, (short) 0, work));
        assertEquals(CardConstants.SW_SECURITY_STATUS_NOT_SATISFIED, lockedEx.getReason());

        crypto.initFromPin(pin, (short) 0, (short) pin.length, cardId);
        short cipherLen = crypto.encrypt(plain, (short) 0, (short) plain.length, cipher, (short) 0, work);
        assertTrue(cipherLen > plain.length);
        // Ciphertext must not contain plaintext verbatim
        assertFalse(new String(cipher, 0, cipherLen, StandardCharsets.ISO_8859_1).contains("Nguyen Van A"));

        byte[] decrypted = new byte[plain.length + 32];
        short plainLen = crypto.decrypt(cipher, (short) 0, cipherLen, decrypted, (short) 0);
        assertEquals(plain.length, plainLen);
        assertArrayEquals(plain, Arrays.copyOf(decrypted, plainLen));

        // clearSessionKeys wipes transient DEK -> decrypt must fail with 0x6982
        crypto.clearSessionKeys();
        javacard.framework.ISOException wipedEx = assertThrows(javacard.framework.ISOException.class,
                () -> crypto.decrypt(cipher, (short) 0, cipherLen, decrypted, (short) 0));
        assertEquals(CardConstants.SW_SECURITY_STATUS_NOT_SATISFIED, wipedEx.getReason());

        // Re-unlock with the same PIN restores decryption
        crypto.unlockWithPin(pin, (short) 0, (short) pin.length, cardId);
        short plainLen2 = crypto.decrypt(cipher, (short) 0, cipherLen, decrypted, (short) 0);
        assertEquals(plain.length, plainLen2);
        assertArrayEquals(plain, Arrays.copyOf(decrypted, plainLen2));

        // Wrong PIN fails MAC check on wrappedDek (0x6985)
        byte[] wrongPin = "135790".getBytes(StandardCharsets.UTF_8);
        crypto.clearSessionKeys();
        javacard.framework.ISOException wrongPinEx = assertThrows(javacard.framework.ISOException.class,
                () -> crypto.unlockWithPin(wrongPin, (short) 0, (short) wrongPin.length, cardId));
        assertEquals(CardConstants.SW_CONDITIONS_NOT_SATISFIED, wrongPinEx.getReason());

        // Re-unlock with correct PIN and flip 1 bit in ciphertext -> MAC check must reject with 0x6985
        crypto.unlockWithPin(pin, (short) 0, (short) pin.length, cardId);
        cipher[20] ^= 0x01;
        javacard.framework.ISOException ex = assertThrows(javacard.framework.ISOException.class,
                () -> crypto.decrypt(cipher, (short) 0, cipherLen, decrypted, (short) 0));
        assertEquals(CardConstants.SW_CONDITIONS_NOT_SATISFIED, ex.getReason());
    }

    @Test
    void testPinDerivedKeyRequiresPinForProfileAndPhotoAndSurvivesPinChangeAndSnapshot() {
        byte[] cardId1 = "CNTT202612200001".getBytes(StandardCharsets.US_ASCII);
        byte[] initPin = "246810".getBytes(StandardCharsets.UTF_8);
        byte[] newPin = "357913".getBytes(StandardCharsets.UTF_8);
        byte[] stuBytes = "SV20260099".getBytes(StandardCharsets.UTF_8);

        AppletLifecycleHook.beginCapture();
        CardSimulator sim1 = new CardSimulator();
        sim1.installApplet(appletAid, StudentCardApplet.class);
        StudentCardApplet applet1 = AppletLifecycleHook.finishCapture();
        assertNotNull(applet1);
        assertTrue(sim1.selectApplet(appletAid));

        ByteBuffer initBuf = ByteBuffer.allocate(1 + 16 + 1 + stuBytes.length + 1 + initPin.length);
        initBuf.put((byte) 0x01).put(cardId1).put((byte) stuBytes.length).put(stuBytes)
                .put((byte) initPin.length).put(initPin);
        assertEquals(0x9000, sim1.transmitCommand(new CommandAPDU(0x80, 0x10, 0x00, 0x00, initBuf.array())).getSW());

        // Verify PIN, write TLV profile & multi-chunk photo
        assertEquals(0x9000, sim1.transmitCommand(new CommandAPDU(0x80, 0x20, 0x00, 0x00, encodePinPayload("246810"))).getSW());
        byte[] tlv = new byte[]{0x01, 0x01, 0x04, 'S', 'V', '9', '9'};
        assertEquals(0x9000, sim1.transmitCommand(new CommandAPDU(0x80, 0x40, 0x00, 0x00, tlv)).getSW());
        byte[] photo = new byte[400];
        for (int i = 0; i < photo.length; i++) {
            photo[i] = (byte) ((i * 7 + 13) & 0xFF);
        }
        writePhotoInChunks(sim1, photo, 250);

        // Snapshot stores encrypted ciphertext (not plaintext) and preserves kdfSalt + wrappedDek
        CardSnapshot snap = applet1.exportSnapshot(APPLET_AID_HEX);
        assertTrue(snap.isDataEncrypted());
        assertEquals(16, snap.getKdfSalt().length);
        assertEquals(com.smartcard.applet.manager.CryptoManager.WRAPPED_DEK_LENGTH, snap.getWrappedDek().length);
        assertTrue(snap.getProfileData().length > tlv.length);
        assertTrue(snap.getPhotoData().length > photo.length);
        assertFalse(Arrays.equals(photo, snap.getPhotoData()));

        // Re-select applet -> transient keys wiped -> GET_PROFILE & READ_PHOTO return 0x6982
        assertTrue(sim1.selectApplet(appletAid));
        assertEquals(CardConstants.SW_SECURITY_STATUS_NOT_SATISFIED & 0xFFFF,
                sim1.transmitCommand(new CommandAPDU(0x80, 0x41, 0x00, 0x00, 200)).getSW());
        assertEquals(CardConstants.SW_SECURITY_STATUS_NOT_SATISFIED & 0xFFFF,
                sim1.transmitCommand(new CommandAPDU(0x80, 0x43, 0x00, 0x00, 200)).getSW());

        // GET_CARD_INFO remains public and returns 16-byte ASCII cardId
        ResponseAPDU infoResp = sim1.transmitCommand(new CommandAPDU(0x80, 0x11, 0x00, 0x00, 64));
        assertEquals(0x9000, infoResp.getSW());
        assertArrayEquals(cardId1, Arrays.copyOfRange(infoResp.getData(), 2, 18));

        // CHANGE_PIN re-wraps DEK atomically with fresh salt
        byte[] oldSalt = snap.getKdfSalt();
        byte[] oldWrapped = snap.getWrappedDek();
        byte[] changePayload = ByteBuffer.allocate(14)
                .put(encodePinPayload("246810"))
                .put(encodePinPayload("357913"))
                .array();
        assertEquals(0x9000, sim1.transmitCommand(new CommandAPDU(0x80, 0x21, 0x00, 0x00, changePayload)).getSW());
        CardSnapshot afterChange = applet1.exportSnapshot(APPLET_AID_HEX);
        assertFalse(Arrays.equals(oldSalt, afterChange.getKdfSalt()));
        assertFalse(Arrays.equals(oldWrapped, afterChange.getWrappedDek()));

        // Restore into a fresh applet instance -> old PIN fails, new PIN decrypts both profile & photo
        AppletLifecycleHook.beginCapture();
        CardSimulator sim2 = new CardSimulator();
        sim2.installApplet(appletAid, StudentCardApplet.class);
        StudentCardApplet applet2 = AppletLifecycleHook.finishCapture();
        assertNotNull(applet2);
        applet2.restoreSnapshot(afterChange);
        assertTrue(sim2.selectApplet(appletAid));

        assertEquals(CardConstants.SW_SECURITY_STATUS_NOT_SATISFIED & 0xFFFF,
                sim2.transmitCommand(new CommandAPDU(0x80, 0x41, 0x00, 0x00, 200)).getSW());
        assertEquals(0x63C8, sim2.transmitCommand(new CommandAPDU(0x80, 0x20, 0x00, 0x00, encodePinPayload("246810"))).getSW());
        assertEquals(0x9000, sim2.transmitCommand(new CommandAPDU(0x80, 0x20, 0x00, 0x00, encodePinPayload("357913"))).getSW());

        ResponseAPDU profResp = sim2.transmitCommand(new CommandAPDU(0x80, 0x41, 0x00, 0x00, tlv.length));
        assertEquals(0x9000, profResp.getSW());
        assertArrayEquals(tlv, profResp.getData());
        assertArrayEquals(photo, readFullPhoto(sim2, 200));
    }

    @Test
    void testChangePinRejectsSameAsOldPin() {
        assertEquals(0x9000, initializeTestCard("SV20260088", "258047").getSW());
        byte[] samePinPayload = new byte[14];
        System.arraycopy(encodePinPayload("258047"), 0, samePinPayload, 0, 7);
        System.arraycopy(encodePinPayload("258047"), 0, samePinPayload, 7, 7);
        ResponseAPDU resp = simulator.transmitCommand(
                new CommandAPDU(0x80, 0x21, 0x00, 0x00, samePinPayload));
        assertEquals(CardConstants.SW_INVALID_PIN_FORMAT & 0xFFFF, resp.getSW());
    }

    @Test
    void testRsaCardAuthenticationFlow() throws Exception {
        assertEquals(0x9000, initializeTestCard("SV20260090", "246810").getSW());
        assertEquals(0x9000, simulator.transmitCommand(new CommandAPDU(0x80, 0x30, 0x00, 0x00)).getSW());

        byte[] challenge = new byte[48];
        new java.security.SecureRandom().nextBytes(challenge);

        // AUTHENTICATE_CARD before RSA key generation -> 9A0E
        ResponseAPDU authEarly = simulator.transmitCommand(
                new CommandAPDU(0x80, 0x34, 0x00, 0x00, challenge, 128));
        assertEquals(CardConstants.SW_RSA_KEY_NOT_INIT & 0xFFFF, authEarly.getSW());

        // GENERATE_RSA_KEY_PAIR once; second attempt -> 9A0F
        assertEquals(0x9000, simulator.transmitCommand(new CommandAPDU(0x80, 0x35, 0x00, 0x00)).getSW());
        assertEquals(CardConstants.SW_RSA_KEY_ALREADY_INIT & 0xFFFF,
                simulator.transmitCommand(new CommandAPDU(0x80, 0x35, 0x00, 0x00)).getSW());

        // GET_RSA_PUBLIC_KEY: 02 || 80 || N(128) || E(3, 65537)
        ResponseAPDU pubResp = simulator.transmitCommand(new CommandAPDU(0x80, 0x33, 0x00, 0x00, 133));
        assertEquals(0x9000, pubResp.getSW());
        byte[] pub = pubResp.getData();
        assertEquals(133, pub.length);
        assertEquals(CardConstants.ALG_RSA, pub[0]);
        assertEquals(CardConstants.RSA_MODULUS_LEN, pub[1] & 0xFF);
        byte[] modulus = Arrays.copyOfRange(pub, 2, 2 + CardConstants.RSA_MODULUS_LEN);
        int exp = ((pub[130] & 0xFF) << 16) | ((pub[131] & 0xFF) << 8) | (pub[132] & 0xFF);
        assertEquals(65537, exp);

        // AUTHENTICATE_CARD signs the challenge (SHA-256 with RSA, PKCS#1 v1.5)
        ResponseAPDU authResp = simulator.transmitCommand(
                new CommandAPDU(0x80, 0x34, 0x00, 0x00, challenge, 128));
        assertEquals(0x9000, authResp.getSW());
        byte[] sig = authResp.getData();
        assertEquals(CardConstants.RSA_SIGNATURE_LEN, sig.length);

        java.security.spec.RSAPublicKeySpec spec = new java.security.spec.RSAPublicKeySpec(
                new java.math.BigInteger(1, modulus), java.math.BigInteger.valueOf(65537));
        PublicKey rsaPub = KeyFactory.getInstance("RSA").generatePublic(spec);
        Signature verifier = Signature.getInstance("SHA256withRSA");
        verifier.initVerify(rsaPub);
        verifier.update(challenge);
        assertTrue(verifier.verify(sig), "RSA card-auth signature must verify against exported public key");

        // A different challenge must NOT verify
        byte[] other = challenge.clone();
        other[0] ^= 0x01;
        verifier.initVerify(rsaPub);
        verifier.update(other);
        assertFalse(verifier.verify(sig));

        // Challenge length enforcement (< 16 bytes -> 6A80)
        ResponseAPDU shortAuth = simulator.transmitCommand(
                new CommandAPDU(0x80, 0x34, 0x00, 0x00, new byte[8], 128));
        assertEquals(CardConstants.SW_WRONG_DATA & 0xFFFF, shortAuth.getSW());

        // GET_CARD_CAPABILITIES advertises the RSA auth bit
        ResponseAPDU capResp = simulator.transmitCommand(new CommandAPDU(0x80, 0x51, 0x00, 0x00, 9));
        assertEquals(0x9000, capResp.getSW());
        byte[] cap = capResp.getData();
        short flags = (short) (((cap[3] & 0xFF) << 8) | (cap[4] & 0xFF));
        assertTrue((flags & CardConstants.CAP_RSA_AUTH) != 0);
    }

    @Test
    void testRsaKeySurvivesSnapshotRestore() throws Exception {
        CardSimulator sim1 = new CardSimulator();
        AID customAid = AIDUtil.create("F05353430102");
        AppletLifecycleHook.beginCapture();
        sim1.installApplet(customAid, StudentCardApplet.class);
        StudentCardApplet applet1 = AppletLifecycleHook.finishCapture();
        assertNotNull(applet1);
        assertTrue(sim1.selectApplet(customAid));

        assertEquals(0x9000, initializeTestCard("SV20260091", "246810", sim1).getSW());
        assertEquals(0x9000, sim1.transmitCommand(new CommandAPDU(0x80, 0x30, 0x00, 0x00)).getSW());
        assertEquals(0x9000, sim1.transmitCommand(new CommandAPDU(0x80, 0x35, 0x00, 0x00)).getSW());

        byte[] challenge = new byte[32];
        new java.security.SecureRandom().nextBytes(challenge);
        ResponseAPDU sig1 = sim1.transmitCommand(new CommandAPDU(0x80, 0x34, 0x00, 0x00, challenge, 128));
        assertEquals(0x9000, sig1.getSW());

        CardSnapshot snapshot = applet1.exportSnapshot("F05353430102");
        assertTrue(snapshot.isRsaKeyGenerated());

        CardSimulator sim2 = new CardSimulator();
        AppletLifecycleHook.beginCapture();
        sim2.installApplet(customAid, StudentCardApplet.class);
        StudentCardApplet applet2 = AppletLifecycleHook.finishCapture();
        assertNotNull(applet2);
        applet2.restoreSnapshot(snapshot);
        assertTrue(sim2.selectApplet(customAid));

        // Restored card can still authenticate with the same RSA key
        ResponseAPDU sig2 = sim2.transmitCommand(new CommandAPDU(0x80, 0x34, 0x00, 0x00, challenge, 128));
        assertEquals(0x9000, sig2.getSW());
        assertArrayEquals(sig1.getData(), sig2.getData());

        // Exported public key is unchanged after restore
        ResponseAPDU pubResp = sim2.transmitCommand(new CommandAPDU(0x80, 0x33, 0x00, 0x00, 133));
        assertEquals(0x9000, pubResp.getSW());
        assertEquals(133, pubResp.getData().length);
    }

    @Test
    void testAdminResetPinRekeysAndPreservesSigningKeys() {
        assertEquals(0x9000, initializeTestCard("SV20260099", "246810").getSW());
        assertEquals(0x9000, simulator.transmitCommand(new CommandAPDU(0x80, 0x30, 0x00, 0x00)).getSW());
        assertEquals(0x9000, simulator.transmitCommand(new CommandAPDU(0x80, 0x35, 0x00, 0x00)).getSW());

        byte[] ecPubBefore = simulator.transmitCommand(new CommandAPDU(0x80, 0x31, 0x00, 0x00, 68)).getData();
        byte[] rsaPubBefore = simulator.transmitCommand(new CommandAPDU(0x80, 0x33, 0x00, 0x00, 133)).getData();

        // Student changes PIN from 246810 -> 905182 and writes profile + photo
        byte[] change1 = ByteBuffer.allocate(1 + 6 + 1 + 6)
                .put((byte) 6).put("246810".getBytes(StandardCharsets.UTF_8))
                .put((byte) 6).put("905182".getBytes(StandardCharsets.UTF_8))
                .array();
        assertEquals(0x9000, simulator.transmitCommand(new CommandAPDU(0x80, 0x21, 0x00, 0x00, change1)).getSW());
        assertEquals(0x9000, simulator.transmitCommand(new CommandAPDU(0x80, 0x20, 0x00, 0x00, encodePinPayload("905182"))).getSW());

        byte[] originalTlv = new byte[]{0x01, 0x01, 0x04, 'S', 'V', '9', '9'};
        assertEquals(0x9000, simulator.transmitCommand(new CommandAPDU(0x80, 0x40, 0x00, 0x00, originalTlv)).getSW());
        byte[] originalPhoto = new byte[]{0x01, 0x02, 0x03, 0x04, 0x05, 0x06};
        writePhotoInChunks(simulator, originalPhoto, 250);

        // Simulate student forgetting PIN and getting card blocked (9 wrong tries)
        for (int i = 0; i < 8; i++) {
            simulator.transmitCommand(new CommandAPDU(0x80, 0x20, 0x00, 0x00, encodePinPayload("111111")));
        }
        assertEquals(0x6983, simulator.transmitCommand(new CommandAPDU(0x80, 0x20, 0x00, 0x00, encodePinPayload("111111"))).getSW());

        // Admin executes INS_RESET_PIN (0x23) with temp PIN 482910
        assertEquals(0x9000, simulator.transmitCommand(
                new CommandAPDU(0x80, 0x23, 0x00, 0x00, encodePinPayload("482910"))).getSW());

        // Old ciphertext is cleared (profile -> 9A09, photo -> 9A0C)
        assertEquals(0x9A09, simulator.transmitCommand(new CommandAPDU(0x80, 0x41, 0x00, 0x00, 200)).getSW());
        assertEquals(0x9A0C, simulator.transmitCommand(new CommandAPDU(0x80, 0x43, 0x00, 0x00, 250)).getSW());

        // Admin re-provisions profile & photo immediately in the unlocked session (encrypted under K(482910))
        assertEquals(0x9000, simulator.transmitCommand(new CommandAPDU(0x80, 0x40, 0x00, 0x00, originalTlv)).getSW());
        writePhotoInChunks(simulator, originalPhoto, 250);

        // Deselect / reselect clears session keys; old PIN 905182 is rejected, temp PIN 482910 succeeds
        assertTrue(simulator.selectApplet(appletAid));
        assertEquals(0x63C8, simulator.transmitCommand(new CommandAPDU(0x80, 0x20, 0x00, 0x00, encodePinPayload("905182"))).getSW());
        assertEquals(0x9000, simulator.transmitCommand(new CommandAPDU(0x80, 0x20, 0x00, 0x00, encodePinPayload("482910"))).getSW());

        // mustChangePin is true
        ResponseAPDU pinStatus = simulator.transmitCommand(new CommandAPDU(0x80, 0x22, 0x00, 0x00, 5));
        assertEquals(0x9000, pinStatus.getSW());
        assertEquals(1, pinStatus.getData()[4]);

        // Student changes temp PIN 482910 -> 739154; profile & photo remain decryptable under new K(739154)
        byte[] change2 = ByteBuffer.allocate(1 + 6 + 1 + 6)
                .put((byte) 6).put("482910".getBytes(StandardCharsets.UTF_8))
                .put((byte) 6).put("739154".getBytes(StandardCharsets.UTF_8))
                .array();
        assertEquals(0x9000, simulator.transmitCommand(new CommandAPDU(0x80, 0x21, 0x00, 0x00, change2)).getSW());
        assertTrue(simulator.selectApplet(appletAid));
        assertEquals(0x9000, simulator.transmitCommand(new CommandAPDU(0x80, 0x20, 0x00, 0x00, encodePinPayload("739154"))).getSW());

        ResponseAPDU profRead = simulator.transmitCommand(new CommandAPDU(0x80, 0x41, 0x00, 0x00, 200));
        assertEquals(0x9000, profRead.getSW());
        assertArrayEquals(originalTlv, profRead.getData());
        assertArrayEquals(originalPhoto, readFullPhoto(simulator, 250));

        // ECDSA and RSA keys are untouched
        assertArrayEquals(ecPubBefore, simulator.transmitCommand(new CommandAPDU(0x80, 0x31, 0x00, 0x00, 68)).getData());
        assertArrayEquals(rsaPubBefore, simulator.transmitCommand(new CommandAPDU(0x80, 0x33, 0x00, 0x00, 133)).getData());
    }

    private ResponseAPDU initializeTestCard(String studentCode, String pin, CardSimulator sim) {
        byte[] cardId = new byte[16];
        for (int i = 0; i < 16; i++) cardId[i] = (byte) (i + 1);
        byte[] studentId = studentCode.getBytes(StandardCharsets.UTF_8);
        byte[] pinBytes = pin.getBytes(StandardCharsets.UTF_8);
        ByteBuffer initBuf = ByteBuffer.allocate(1 + 16 + 1 + studentId.length + 1 + pinBytes.length);
        initBuf.put((byte) 0x01);
        initBuf.put(cardId);
        initBuf.put((byte) studentId.length);
        initBuf.put(studentId);
        initBuf.put((byte) pinBytes.length);
        initBuf.put(pinBytes);
        return sim.transmitCommand(new CommandAPDU(0x80, 0x10, 0x00, 0x00, initBuf.array()));
    }

    private static void writePhotoInChunks(CardSimulator sim, byte[] photo, int chunkSize) {
        for (int offset = 0; offset < photo.length; offset += chunkSize) {
            int len = Math.min(chunkSize, photo.length - offset);
            boolean isLast = (offset + len) >= photo.length;
            int cla = isLast ? 0x80 : 0x90;
            byte[] chunk = Arrays.copyOfRange(photo, offset, offset + len);
            ResponseAPDU resp = sim.transmitCommand(
                    new CommandAPDU(cla, 0x42, (offset >> 8) & 0xFF, offset & 0xFF, chunk));
            assertEquals(0x9000, resp.getSW());
        }
    }

    private static byte[] readFullPhoto(CardSimulator sim, int chunkSize) {
        ResponseAPDU infoResp = sim.transmitCommand(new CommandAPDU(0x80, 0x44, 0x00, 0x00, 2));
        assertEquals(0x9000, infoResp.getSW());
        byte[] lenBytes = infoResp.getData();
        int totalLen = ((lenBytes[0] & 0xFF) << 8) | (lenBytes[1] & 0xFF);

        ByteArrayOutputStream out = new ByteArrayOutputStream(totalLen);
        for (int offset = 0; offset < totalLen; offset += chunkSize) {
            int expected = Math.min(chunkSize, totalLen - offset);
            ResponseAPDU readResp = sim.transmitCommand(
                    new CommandAPDU(0x80, 0x43, (offset >> 8) & 0xFF, offset & 0xFF, expected));
            assertEquals(0x9000, readResp.getSW());
            byte[] chunk = readResp.getData();
            assertEquals(expected, chunk.length);
            out.writeBytes(chunk);
        }
        return out.toByteArray();
    }
}
