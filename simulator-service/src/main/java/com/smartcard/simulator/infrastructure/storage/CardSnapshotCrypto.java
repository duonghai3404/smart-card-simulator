package com.smartcard.simulator.infrastructure.storage;

import com.smartcard.applet.CardSnapshot;
import com.smartcard.simulator.api.exception.ErrorCode;
import com.smartcard.simulator.api.exception.SimulatorException;
import com.smartcard.simulator.config.SimulatorProperties;
import org.springframework.stereotype.Component;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;

/**
 * Serializes and encrypts/decrypts CardSnapshot using AES-256-GCM bound to cardId via AAD.
 */
@Component
public class CardSnapshotCrypto {

    private static final byte FORMAT_VERSION = 0x01;
    private static final byte INNER_VERSION_V1 = 0x01;
    private static final byte INNER_VERSION_V2 = 0x02;
    private static final byte INNER_VERSION_V3 = 0x03;
    private static final byte INNER_VERSION_V4 = 0x04;
    private static final byte INNER_VERSION_V5 = 0x05;
    private static final int MAX_FIELD_BYTES = 65535;
    private static final int IV_LENGTH_BYTES = 12;
    private static final int GCM_TAG_BITS = 128;

    private final SimulatorProperties properties;
    private final SecureRandom secureRandom = new SecureRandom();

    public CardSnapshotCrypto(SimulatorProperties properties) {
        this.properties = properties;
    }

    public byte[] encrypt(String cardId, CardSnapshot snapshot) {
        try {
            byte[] plaintext = serialize(snapshot);
            byte[] iv = new byte[IV_LENGTH_BYTES];
            secureRandom.nextBytes(iv);

            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, resolveMasterKey(), new GCMParameterSpec(GCM_TAG_BITS, iv));
            cipher.updateAAD(cardId.getBytes(StandardCharsets.UTF_8));
            byte[] ciphertext = cipher.doFinal(plaintext);

            ByteArrayOutputStream out = new ByteArrayOutputStream(1 + IV_LENGTH_BYTES + ciphertext.length);
            out.write(FORMAT_VERSION);
            out.write(iv);
            out.write(ciphertext);
            return out.toByteArray();
        } catch (SimulatorException e) {
            throw e;
        } catch (Exception e) {
            throw new SimulatorException(ErrorCode.SIMULATOR_INTERNAL_ERROR,
                    "Failed to encrypt virtual card snapshot", e.getMessage());
        }
    }

    public CardSnapshot decrypt(String cardId, byte[] encryptedBlob) {
        if (encryptedBlob == null || encryptedBlob.length < 1 + IV_LENGTH_BYTES + 16) {
            throw new SimulatorException(ErrorCode.SIMULATOR_INTERNAL_ERROR,
                    "Corrupted encrypted card snapshot payload");
        }
        if (encryptedBlob[0] != FORMAT_VERSION) {
            throw new SimulatorException(ErrorCode.SIMULATOR_INTERNAL_ERROR,
                    "Unsupported snapshot format version: " + encryptedBlob[0]);
        }

        try {
            byte[] iv = new byte[IV_LENGTH_BYTES];
            System.arraycopy(encryptedBlob, 1, iv, 0, IV_LENGTH_BYTES);
            int cipherOffset = 1 + IV_LENGTH_BYTES;

            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, resolveMasterKey(), new GCMParameterSpec(GCM_TAG_BITS, iv));
            cipher.updateAAD(cardId.getBytes(StandardCharsets.UTF_8));
            byte[] plaintext = cipher.doFinal(encryptedBlob, cipherOffset, encryptedBlob.length - cipherOffset);
            return deserialize(plaintext);
        } catch (SimulatorException e) {
            throw e;
        } catch (Exception e) {
            throw new SimulatorException(ErrorCode.SIMULATOR_INTERNAL_ERROR,
                    "Failed to decrypt virtual card snapshot", e.getMessage());
        }
    }

    private SecretKey resolveMasterKey() {
        String encoded = properties.getStorage().getMasterKey();
        if (encoded == null || encoded.isBlank()) {
            throw new SimulatorException(ErrorCode.SIMULATOR_INTERNAL_ERROR,
                    "Simulator storage master key is not configured");
        }
        byte[] keyBytes;
        try {
            keyBytes = Base64.getDecoder().decode(encoded.trim());
        } catch (IllegalArgumentException e) {
            throw new SimulatorException(ErrorCode.SIMULATOR_INTERNAL_ERROR,
                    "Simulator storage master key must be valid Base64");
        }
        if (keyBytes.length != 32) {
            throw new SimulatorException(ErrorCode.SIMULATOR_INTERNAL_ERROR,
                    "Simulator storage master key must decode to 32 bytes (256-bit AES)");
        }
        return new SecretKeySpec(keyBytes, "AES");
    }

    private byte[] serialize(CardSnapshot s) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (DataOutputStream dos = new DataOutputStream(baos)) {
            dos.writeByte(INNER_VERSION_V5);
            dos.writeUTF(s.getAppletAid() != null ? s.getAppletAid() : "");
            dos.writeByte(s.getCardState());
            writeBytes(dos, s.getCardId());
            writeBytes(dos, s.getStudentId());
            writeBytes(dos, s.getProfileData());
            writeBytes(dos, s.getPhotoData());
            writeBytes(dos, s.getTransactionCounter());
            dos.writeBoolean(s.isKeyGenerated());
            writeBytes(dos, s.getPrivateKeyS());
            writeBytes(dos, s.getPublicKeyW());
            writeBytes(dos, s.getPinBytes());
            dos.writeByte(s.getPinTriesRemaining());
            dos.writeBoolean(s.isMustChangePin());
            dos.writeBoolean(s.isRsaKeyGenerated());
            writeBytes(dos, s.getRsaPrivateKeyExponent());
            writeBytes(dos, s.getRsaModulus());
            writeBytes(dos, s.getRsaPublicExponent());
            dos.writeBoolean(s.isDataEncrypted());
            writeBytes(dos, s.getKdfSalt());
            writeBytes(dos, s.getWrappedDek());
            dos.writeInt(s.getPhotoPlainLen());
        }
        return baos.toByteArray();
    }

    private CardSnapshot deserialize(byte[] data) throws IOException {
        try (DataInputStream dis = new DataInputStream(new ByteArrayInputStream(data))) {
            byte ver = dis.readByte();
            if (ver != INNER_VERSION_V1 && ver != INNER_VERSION_V2 && ver != INNER_VERSION_V3
                    && ver != INNER_VERSION_V4 && ver != INNER_VERSION_V5) {
                throw new SimulatorException(ErrorCode.SIMULATOR_INTERNAL_ERROR,
                        "Unsupported snapshot inner version: " + ver);
            }
            String appletAid = dis.readUTF();
            byte cardState = dis.readByte();
            byte[] cardId = readBytes(dis);
            byte[] studentId = readBytes(dis);
            byte[] profileData = readBytes(dis);
            byte[] photoData = ver >= INNER_VERSION_V2 ? readBytes(dis) : new byte[0];
            byte[] transactionCounter = readBytes(dis);
            boolean keyGenerated = dis.readBoolean();
            byte[] privateKeyS = readBytes(dis);
            byte[] publicKeyW = readBytes(dis);
            byte[] pinBytes = readBytes(dis);
            byte pinTriesRemaining = dis.readByte();
            boolean mustChangePin = ver >= INNER_VERSION_V3 && dis.readBoolean();
            boolean rsaKeyGenerated = ver >= INNER_VERSION_V4 && dis.readBoolean();
            byte[] rsaPrivateKeyExponent = ver >= INNER_VERSION_V4 ? readBytes(dis) : new byte[0];
            byte[] rsaModulus = ver >= INNER_VERSION_V4 ? readBytes(dis) : new byte[0];
            byte[] rsaPublicExponent = ver >= INNER_VERSION_V4 ? readBytes(dis) : new byte[0];
            boolean dataEncrypted = ver >= INNER_VERSION_V5 && dis.readBoolean();
            byte[] kdfSalt = ver >= INNER_VERSION_V5 ? readBytes(dis) : new byte[0];
            byte[] wrappedDek = ver >= INNER_VERSION_V5 ? readBytes(dis) : new byte[0];
            int photoPlainLen = ver >= INNER_VERSION_V5 ? dis.readInt() : photoData.length;

            return new CardSnapshot(
                    appletAid,
                    cardState,
                    cardId,
                    studentId,
                    profileData,
                    photoData,
                    transactionCounter,
                    keyGenerated,
                    privateKeyS,
                    publicKeyW,
                    pinBytes,
                    pinTriesRemaining,
                    mustChangePin,
                    rsaKeyGenerated,
                    rsaPrivateKeyExponent,
                    rsaModulus,
                    rsaPublicExponent,
                    dataEncrypted,
                    kdfSalt,
                    wrappedDek,
                    photoPlainLen
            );
        }
    }

    private static void writeBytes(DataOutputStream dos, byte[] bytes) throws IOException {
        dos.writeInt(bytes.length);
        if (bytes.length > 0) {
            dos.write(bytes);
        }
    }

    private static byte[] readBytes(DataInputStream dis) throws IOException {
        int len = dis.readInt();
        if (len < 0 || len > MAX_FIELD_BYTES) {
            throw new IOException("Invalid snapshot byte field length: " + len);
        }
        byte[] buf = new byte[len];
        dis.readFully(buf);
        return buf;
    }
}
