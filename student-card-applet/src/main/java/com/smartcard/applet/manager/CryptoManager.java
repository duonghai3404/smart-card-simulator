package com.smartcard.applet.manager;

import com.smartcard.applet.CardConstants;
import javacard.framework.ISOException;
import javacard.framework.Util;
import javacard.security.AESKey;
import javacard.security.CryptoException;
import javacard.security.KeyBuilder;
import javacard.security.MessageDigest;
import javacard.security.RandomData;
import javacardx.crypto.Cipher;

/**
 * Provides on-card AES-128-CBC authenticated encryption (Encrypt-then-MAC with SHA-256)
 * for protecting persistent student profile data inside the Java Card Applet.
 *
 * Ciphertext layout: [IV (16B) | AES-128-CBC PKCS#7 ciphertext (16*N bytes) | MAC tag (32B)].
 */
public class CryptoManager {

    public static final short AES_BLOCK_SIZE = (short) 16;
    public static final short IV_LENGTH = (short) 16;
    public static final short MAC_LENGTH = (short) 32;
    public static final short ENCRYPTION_OVERHEAD = (short) (IV_LENGTH + AES_BLOCK_SIZE + MAC_LENGTH);

    private AESKey aesKey;
    private Cipher aesCipher;
    private MessageDigest sha256;
    private RandomData randomData;
    private final byte[] macKey;
    private final byte[] scratchBlock;
    private boolean aesAvailable;

    public CryptoManager() {
        this.macKey = new byte[(short) 32];
        this.scratchBlock = new byte[(short) 64];
        try {
            this.randomData = RandomData.getInstance(RandomData.ALG_SECURE_RANDOM);
            this.sha256 = MessageDigest.getInstance(MessageDigest.ALG_SHA_256, false);
            this.aesCipher = Cipher.getInstance(Cipher.ALG_AES_BLOCK_128_CBC_NOPAD, false);
            this.aesKey = (AESKey) KeyBuilder.buildKey(KeyBuilder.TYPE_AES, KeyBuilder.LENGTH_AES_128, false);

            // Generate per-card random AES-128 key and MAC key on-card
            byte[] keyMaterial = new byte[(short) 48];
            randomData.generateData(keyMaterial, (short) 0, (short) 48);
            aesKey.setKey(keyMaterial, (short) 0);
            Util.arrayCopyNonAtomic(keyMaterial, (short) 16, macKey, (short) 0, (short) 32);
            Util.arrayFillNonAtomic(keyMaterial, (short) 0, (short) 48, (byte) 0);
            this.aesAvailable = true;
        } catch (CryptoException e) {
            this.aesAvailable = false;
        }
    }

    public boolean isAesAvailable() {
        return aesAvailable;
    }

    /**
     * Encrypts plaintext[srcOff..srcOff+srcLen) into dst[dstOff..).
     * Returns total output length: IV(16) + paddedCipherLen + MAC(32).
     */
    public short encrypt(byte[] src, short srcOff, short srcLen, byte[] dst, short dstOff, byte[] workBuf) {
        if (!aesAvailable) {
            ISOException.throwIt(CardConstants.SW_UNSUPPORTED_CRYPTO);
        }
        if (srcLen < (short) 0) {
            ISOException.throwIt(CardConstants.SW_WRONG_LENGTH);
        }

        // 1. PKCS#7 padding into workBuf
        short padLen = (short) (AES_BLOCK_SIZE - (srcLen % AES_BLOCK_SIZE));
        short paddedLen = (short) (srcLen + padLen);
        if (paddedLen > (short) workBuf.length) {
            ISOException.throwIt(CardConstants.SW_WRONG_LENGTH);
        }
        if (srcLen > (short) 0) {
            Util.arrayCopyNonAtomic(src, srcOff, workBuf, (short) 0, srcLen);
        }
        Util.arrayFillNonAtomic(workBuf, srcLen, padLen, (byte) padLen);

        // 2. Generate random 16-byte IV into dst[dstOff..dstOff+16)
        randomData.generateData(dst, dstOff, IV_LENGTH);

        // 3. AES-128-CBC encrypt
        aesCipher.init(aesKey, Cipher.MODE_ENCRYPT, dst, dstOff, IV_LENGTH);
        short cipherLen = aesCipher.doFinal(workBuf, (short) 0, paddedLen, dst, (short) (dstOff + IV_LENGTH));

        // Wipe plaintext copy in workBuf
        Util.arrayFillNonAtomic(workBuf, (short) 0, paddedLen, (byte) 0);

        // 4. Encrypt-then-MAC: SHA-256(macKey || IV || ciphertext)
        short macOffset = (short) (dstOff + IV_LENGTH + cipherLen);
        computeMac(dst, dstOff, (short) (IV_LENGTH + cipherLen), dst, macOffset);

        return (short) (IV_LENGTH + cipherLen + MAC_LENGTH);
    }

    /**
     * Verifies MAC and decrypts src[srcOff..srcOff+srcLen) into dst[dstOff..).
     * Returns unpadded plaintext length.
     */
    public short decrypt(byte[] src, short srcOff, short srcLen, byte[] dst, short dstOff) {
        if (!aesAvailable) {
            ISOException.throwIt(CardConstants.SW_UNSUPPORTED_CRYPTO);
        }
        short minLen = (short) (IV_LENGTH + AES_BLOCK_SIZE + MAC_LENGTH);
        if (srcLen < minLen) {
            ISOException.throwIt(CardConstants.SW_WRONG_DATA);
        }

        short ivAndCipherLen = (short) (srcLen - MAC_LENGTH);
        short cipherLen = (short) (ivAndCipherLen - IV_LENGTH);
        if ((cipherLen % AES_BLOCK_SIZE) != (short) 0) {
            ISOException.throwIt(CardConstants.SW_WRONG_DATA);
        }

        // 1. Verify MAC in constant time
        computeMac(src, srcOff, ivAndCipherLen, scratchBlock, (short) 0);
        short expectedMacOff = (short) (srcOff + ivAndCipherLen);
        if (!constantTimeEquals(scratchBlock, (short) 0, src, expectedMacOff, MAC_LENGTH)) {
            ISOException.throwIt(CardConstants.SW_CONDITIONS_NOT_SATISFIED);
        }

        // 2. AES-128-CBC decrypt
        aesCipher.init(aesKey, Cipher.MODE_DECRYPT, src, srcOff, IV_LENGTH);
        short paddedLen = aesCipher.doFinal(src, (short) (srcOff + IV_LENGTH), cipherLen, dst, dstOff);

        // 3. Validate and strip PKCS#7 padding
        short padLen = (short) (dst[(short) (dstOff + paddedLen - 1)] & 0xFF);
        if (padLen < (short) 1 || padLen > AES_BLOCK_SIZE || padLen > paddedLen) {
            ISOException.throwIt(CardConstants.SW_WRONG_DATA);
        }
        for (short i = (short) (paddedLen - padLen); i < paddedLen; i++) {
            if ((short) (dst[(short) (dstOff + i)] & 0xFF) != padLen) {
                ISOException.throwIt(CardConstants.SW_WRONG_DATA);
            }
        }
        return (short) (paddedLen - padLen);
    }

    private void computeMac(byte[] data, short dataOff, short dataLen, byte[] out, short outOff) {
        sha256.reset();
        sha256.update(macKey, (short) 0, (short) macKey.length);
        sha256.doFinal(data, dataOff, dataLen, out, outOff);
    }

    private static boolean constantTimeEquals(byte[] a, short aOff, byte[] b, short bOff, short len) {
        byte diff = (byte) 0;
        for (short i = (short) 0; i < len; i++) {
            diff |= (byte) (a[(short) (aOff + i)] ^ b[(short) (bOff + i)]);
        }
        return diff == (byte) 0;
    }
}
