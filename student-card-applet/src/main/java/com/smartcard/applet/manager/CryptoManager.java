package com.smartcard.applet.manager;

import com.smartcard.applet.CardConstants;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.Util;
import javacard.security.AESKey;
import javacard.security.CryptoException;
import javacard.security.KeyBuilder;
import javacard.security.MessageDigest;
import javacard.security.RandomData;
import javacardx.crypto.Cipher;

/**
 * Provides 2-tier PIN-derived authenticated encryption (AES-128-CBC Encrypt-then-MAC with SHA-256)
 * for protecting persistent student profile and photo data inside the Java Card Applet.
 *
 * Tier 1 (KEK): K_pin (48B = kekAes[16B] || kekMac[32B]) = PBKDF2-HMAC-SHA256(PIN, kdfSalt[16B] || cardId[16B], 1000).
 * Tier 2 (DEK): Random per-card DEK (48B = dekAes[16B] || dekMac[32B]), wrapped by K_pin into wrappedDek (112B).
 *
 * Session DEK lives strictly in transient RAM (CLEAR_ON_DESELECT) and is wiped on deselect / session reset.
 * Ciphertext layout: [IV (16B) | AES-128-CBC PKCS#7 ciphertext (16*N bytes) | MAC tag (32B)].
 */
public class CryptoManager {

    public static final short AES_BLOCK_SIZE = (short) 16;
    public static final short IV_LENGTH = (short) 16;
    public static final short MAC_LENGTH = (short) 32;
    public static final short ENCRYPTION_OVERHEAD = (short) (IV_LENGTH + AES_BLOCK_SIZE + MAC_LENGTH);

    public static final short KDF_SALT_LENGTH = (short) 16;
    public static final short KDF_ITERATIONS = (short) 1000;
    public static final short DEK_AES_LENGTH = (short) 16;
    public static final short DEK_MAC_LENGTH = (short) 32;
    public static final short DEK_TOTAL_LENGTH = (short) (DEK_AES_LENGTH + DEK_MAC_LENGTH); // 48B
    public static final short WRAPPED_DEK_LENGTH = (short) (IV_LENGTH + 64 + MAC_LENGTH); // 112B

    private static final short HMAC_BLOCK_SIZE = (short) 64;
    private static final short SHA256_LEN = (short) 32;
    private static final byte HMAC_IPAD = (byte) 0x36;
    private static final byte HMAC_OPAD = (byte) 0x5C;

    private AESKey aesKey;
    private Cipher aesCipher;
    private MessageDigest sha256;
    private RandomData randomData;
    private boolean aesAvailable;

    // Persistent key-wrapping material (stored in EEPROM & snapshot V5)
    private final byte[] kdfSalt;
    private final byte[] wrappedDek;
    private boolean wrappedDekInitialized;

    // Transient RAM session state (wiped on deselect / session reset)
    private final byte[] sessionDekAes;
    private final byte[] sessionDekMac;
    private final byte[] sessionFlags; // [0] == 1 when unlocked
    private final byte[] scratchBlock;

    // Reusable KDF work buffers (transient when possible)
    private final byte[] kdfKeyBlock;
    private final byte[] kdfPadBuf;
    private final byte[] kdfSaltCombined;
    private final byte[] kdfU;
    private final byte[] kdfT;
    private final byte[] kdfDerived;
    private final byte[] wrapWork;
    private final byte[] tempDek;

    public CryptoManager() {
        this.kdfSalt = new byte[KDF_SALT_LENGTH];
        this.wrappedDek = new byte[WRAPPED_DEK_LENGTH];
        this.wrappedDekInitialized = false;

        this.sessionDekAes = allocTransient(DEK_AES_LENGTH);
        this.sessionDekMac = allocTransient(DEK_MAC_LENGTH);
        this.sessionFlags = allocTransient((short) 1);
        this.scratchBlock = allocTransient((short) 64);

        this.kdfKeyBlock = allocTransient(HMAC_BLOCK_SIZE);
        this.kdfPadBuf = allocTransient(HMAC_BLOCK_SIZE);
        this.kdfSaltCombined = allocTransient((short) (KDF_SALT_LENGTH + CardConstants.CARD_ID_LENGTH));
        this.kdfU = allocTransient(SHA256_LEN);
        this.kdfT = allocTransient(SHA256_LEN);
        this.kdfDerived = allocTransient(DEK_TOTAL_LENGTH);
        this.wrapWork = allocTransient((short) 64);
        this.tempDek = allocTransient((short) 64); // 48B DEK + 16B PKCS#7 padding block during AES-CBC unwrap

        try {
            this.randomData = RandomData.getInstance(RandomData.ALG_SECURE_RANDOM);
            this.sha256 = MessageDigest.getInstance(MessageDigest.ALG_SHA_256, false);
            this.aesCipher = Cipher.getInstance(Cipher.ALG_AES_BLOCK_128_CBC_NOPAD, false);
            this.aesKey = (AESKey) KeyBuilder.buildKey(
                    KeyBuilder.TYPE_AES, KeyBuilder.LENGTH_AES_128, false);
            this.aesAvailable = true;
        } catch (CryptoException e) {
            this.aesAvailable = false;
        }
    }

    private static byte[] allocTransient(short len) {
        try {
            return JCSystem.makeTransientByteArray(len, JCSystem.CLEAR_ON_DESELECT);
        } catch (Exception e) {
            return new byte[len];
        }
    }

    public boolean isAesAvailable() {
        return aesAvailable;
    }

    public boolean isWrappedDekInitialized() {
        return wrappedDekInitialized;
    }

    public boolean isKeyUnlocked() {
        return aesAvailable && sessionFlags[(short) 0] == (byte) 1;
    }

    /**
     * Initializes a fresh random salt & DEK, derives K_pin from initial PIN + (kdfSalt || cardId),
     * wraps DEK into wrappedDek, and loads DEK into transient session RAM.
     */
    public void initFromPin(byte[] pinBuf, short pinOff, short pinLen, byte[] cardId) {
        ensureCryptoAvailable();
        randomData.generateData(kdfSalt, (short) 0, KDF_SALT_LENGTH);
        randomData.generateData(tempDek, (short) 0, DEK_TOTAL_LENGTH);
        try {
            deriveKek(pinBuf, pinOff, pinLen, kdfSalt, cardId, kdfDerived);
            wrapWithKey(tempDek, (short) 0, DEK_TOTAL_LENGTH, kdfDerived, wrappedDek, (short) 0);
            wrappedDekInitialized = true;
            loadSessionDek(tempDek, (short) 0);
        } finally {
            wipeBuffer(kdfDerived);
            wipeBuffer(tempDek);
            wipeBuffer(wrapWork);
        }
    }

    /**
     * Derives K_pin from verified PIN + (kdfSalt || cardId), unwraps wrappedDek,
     * and loads DEK into transient session RAM.
     */
    public void unlockWithPin(byte[] pinBuf, short pinOff, short pinLen, byte[] cardId) {
        ensureCryptoAvailable();
        if (!wrappedDekInitialized) {
            ISOException.throwIt(CardConstants.SW_CONDITIONS_NOT_SATISFIED);
        }
        try {
            deriveKek(pinBuf, pinOff, pinLen, kdfSalt, cardId, kdfDerived);
            short plainLen = unwrapWithKey(wrappedDek, (short) 0, WRAPPED_DEK_LENGTH, kdfDerived, tempDek, (short) 0);
            if (plainLen != DEK_TOTAL_LENGTH) {
                ISOException.throwIt(CardConstants.SW_CONDITIONS_NOT_SATISFIED);
            }
            loadSessionDek(tempDek, (short) 0);
        } finally {
            wipeBuffer(kdfDerived);
            wipeBuffer(tempDek);
            wipeBuffer(wrapWork);
        }
    }

    /**
     * Atomically re-wraps the existing DEK under a fresh salt and K_pin derived from newPin.
     */
    public void rekeyForNewPin(byte[] oldPinBuf, short oldPinOff, short oldPinLen,
                               byte[] newPinBuf, short newPinOff, short newPinLen,
                               byte[] cardId) {
        ensureCryptoAvailable();
        if (!wrappedDekInitialized) {
            initFromPin(newPinBuf, newPinOff, newPinLen, cardId);
            return;
        }
        if (!isKeyUnlocked()) {
            unlockWithPin(oldPinBuf, oldPinOff, oldPinLen, cardId);
        }
        byte[] newSalt = allocTransient(KDF_SALT_LENGTH);
        byte[] newWrapped = allocTransient(WRAPPED_DEK_LENGTH);
        try {
            Util.arrayCopyNonAtomic(sessionDekAes, (short) 0, tempDek, (short) 0, DEK_AES_LENGTH);
            Util.arrayCopyNonAtomic(sessionDekMac, (short) 0, tempDek, DEK_AES_LENGTH, DEK_MAC_LENGTH);

            randomData.generateData(newSalt, (short) 0, KDF_SALT_LENGTH);
            deriveKek(newPinBuf, newPinOff, newPinLen, newSalt, cardId, kdfDerived);
            wrapWithKey(tempDek, (short) 0, DEK_TOTAL_LENGTH, kdfDerived, newWrapped, (short) 0);

            Util.arrayCopyNonAtomic(newSalt, (short) 0, kdfSalt, (short) 0, KDF_SALT_LENGTH);
            Util.arrayCopyNonAtomic(newWrapped, (short) 0, wrappedDek, (short) 0, WRAPPED_DEK_LENGTH);
        } finally {
            wipeBuffer(newSalt);
            wipeBuffer(newWrapped);
            wipeBuffer(kdfDerived);
            wipeBuffer(tempDek);
            wipeBuffer(wrapWork);
        }
    }

    /**
     * Wipes the session DEK from transient RAM (called on deselect, block, or terminate).
     */
    public void clearSessionKeys() {
        wipeBuffer(sessionDekAes);
        wipeBuffer(sessionDekMac);
        sessionFlags[(short) 0] = (byte) 0;
        if (aesKey != null && aesKey.isInitialized()) {
            aesKey.clearKey();
        }
    }

    /**
     * Encrypts plaintext[srcOff..srcOff+srcLen) into dst[dstOff..) using the unlocked session DEK.
     * Returns total output length: IV(16) + paddedCipherLen + MAC(32).
     */
    public short encrypt(byte[] src, short srcOff, short srcLen, byte[] dst, short dstOff, byte[] workBuf) {
        ensureUnlocked();
        if (srcLen < (short) 0) {
            ISOException.throwIt(CardConstants.SW_WRONG_LENGTH);
        }
        return encryptWithKeyMaterial(src, srcOff, srcLen, dst, dstOff, workBuf, sessionDekAes, (short) 0, sessionDekMac, (short) 0);
    }

    /**
     * Verifies MAC and decrypts src[srcOff..srcOff+srcLen) into dst[dstOff..) using the unlocked session DEK.
     * Returns unpadded plaintext length.
     */
    public short decrypt(byte[] src, short srcOff, short srcLen, byte[] dst, short dstOff) {
        ensureUnlocked();
        return decryptWithKeyMaterial(src, srcOff, srcLen, dst, dstOff, sessionDekAes, (short) 0, sessionDekMac, (short) 0);
    }

    private void wrapWithKey(byte[] dek, short dekOff, short dekLen, byte[] kek48, byte[] out, short outOff) {
        encryptWithKeyMaterial(dek, dekOff, dekLen, out, outOff, wrapWork, kek48, (short) 0, kek48, DEK_AES_LENGTH);
    }

    private short unwrapWithKey(byte[] wrapped, short wrappedOff, short wrappedLen, byte[] kek48, byte[] out, short outOff) {
        return decryptWithKeyMaterial(wrapped, wrappedOff, wrappedLen, out, outOff, kek48, (short) 0, kek48, DEK_AES_LENGTH);
    }

    private short encryptWithKeyMaterial(byte[] src, short srcOff, short srcLen,
                                         byte[] dst, short dstOff, byte[] workBuf,
                                         byte[] aesKeyBuf, short aesKeyOff,
                                         byte[] macKeyBuf, short macKeyOff) {
        short padLen = (short) (AES_BLOCK_SIZE - (srcLen % AES_BLOCK_SIZE));
        short paddedLen = (short) (srcLen + padLen);
        if (paddedLen > (short) workBuf.length) {
            ISOException.throwIt(CardConstants.SW_WRONG_LENGTH);
        }
        if (srcLen > (short) 0) {
            Util.arrayCopyNonAtomic(src, srcOff, workBuf, (short) 0, srcLen);
        }
        Util.arrayFillNonAtomic(workBuf, srcLen, padLen, (byte) padLen);

        randomData.generateData(dst, dstOff, IV_LENGTH);

        aesKey.setKey(aesKeyBuf, aesKeyOff);
        aesCipher.init(aesKey, Cipher.MODE_ENCRYPT, dst, dstOff, IV_LENGTH);
        short cipherLen = aesCipher.doFinal(workBuf, (short) 0, paddedLen, dst, (short) (dstOff + IV_LENGTH));
        Util.arrayFillNonAtomic(workBuf, (short) 0, paddedLen, (byte) 0);

        short macOffset = (short) (dstOff + IV_LENGTH + cipherLen);
        computeMac(macKeyBuf, macKeyOff, dst, dstOff, (short) (IV_LENGTH + cipherLen), dst, macOffset);
        return (short) (IV_LENGTH + cipherLen + MAC_LENGTH);
    }

    private short decryptWithKeyMaterial(byte[] src, short srcOff, short srcLen,
                                         byte[] dst, short dstOff,
                                         byte[] aesKeyBuf, short aesKeyOff,
                                         byte[] macKeyBuf, short macKeyOff) {
        short minLen = (short) (IV_LENGTH + AES_BLOCK_SIZE + MAC_LENGTH);
        if (srcLen < minLen) {
            ISOException.throwIt(CardConstants.SW_WRONG_DATA);
        }
        short ivAndCipherLen = (short) (srcLen - MAC_LENGTH);
        short cipherLen = (short) (ivAndCipherLen - IV_LENGTH);
        if ((cipherLen % AES_BLOCK_SIZE) != (short) 0) {
            ISOException.throwIt(CardConstants.SW_WRONG_DATA);
        }

        computeMac(macKeyBuf, macKeyOff, src, srcOff, ivAndCipherLen, scratchBlock, (short) 0);
        if (!constantTimeEquals(scratchBlock, (short) 0, src, (short) (srcOff + ivAndCipherLen), MAC_LENGTH)) {
            ISOException.throwIt(CardConstants.SW_CONDITIONS_NOT_SATISFIED);
        }

        aesKey.setKey(aesKeyBuf, aesKeyOff);
        aesCipher.init(aesKey, Cipher.MODE_DECRYPT, src, srcOff, IV_LENGTH);
        short paddedLen = aesCipher.doFinal(src, (short) (srcOff + IV_LENGTH), cipherLen, dst, dstOff);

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

    private void loadSessionDek(byte[] dek48, short dekOff) {
        Util.arrayCopyNonAtomic(dek48, dekOff, sessionDekAes, (short) 0, DEK_AES_LENGTH);
        Util.arrayCopyNonAtomic(dek48, (short) (dekOff + DEK_AES_LENGTH), sessionDekMac, (short) 0, DEK_MAC_LENGTH);
        aesKey.setKey(sessionDekAes, (short) 0);
        sessionFlags[(short) 0] = (byte) 1;
    }

    private void ensureCryptoAvailable() {
        if (!aesAvailable) {
            ISOException.throwIt(CardConstants.SW_UNSUPPORTED_CRYPTO);
        }
    }

    private void ensureUnlocked() {
        ensureCryptoAvailable();
        if (!isKeyUnlocked()) {
            ISOException.throwIt(CardConstants.SW_SECURITY_STATUS_NOT_SATISFIED);
        }
    }

    private void deriveKek(byte[] pinBuf, short pinOff, short pinLen,
                           byte[] salt16, byte[] cardId, byte[] out48) {
        Util.arrayCopyNonAtomic(salt16, (short) 0, kdfSaltCombined, (short) 0, KDF_SALT_LENGTH);
        short cardIdLen = cardId == null ? (short) 0 : (short) Math.min(cardId.length, CardConstants.CARD_ID_LENGTH);
        if (cardIdLen > (short) 0) {
            Util.arrayCopyNonAtomic(cardId, (short) 0, kdfSaltCombined, KDF_SALT_LENGTH, cardIdLen);
        }
        short totalSaltLen = (short) (KDF_SALT_LENGTH + CardConstants.CARD_ID_LENGTH);
        if (cardIdLen < CardConstants.CARD_ID_LENGTH) {
            Util.arrayFillNonAtomic(kdfSaltCombined, (short) (KDF_SALT_LENGTH + cardIdLen),
                    (short) (CardConstants.CARD_ID_LENGTH - cardIdLen), (byte) 0);
        }

        prepareHmacKey(pinBuf, pinOff, pinLen);
        // Block 1 (32B)
        pbkdf2Block(kdfSaltCombined, totalSaltLen, (byte) 1, kdfT);
        Util.arrayCopyNonAtomic(kdfT, (short) 0, out48, (short) 0, SHA256_LEN);
        // Block 2 (first 16B)
        pbkdf2Block(kdfSaltCombined, totalSaltLen, (byte) 2, kdfT);
        Util.arrayCopyNonAtomic(kdfT, (short) 0, out48, SHA256_LEN, (short) (DEK_TOTAL_LENGTH - SHA256_LEN));

        wipeBuffer(kdfKeyBlock);
        wipeBuffer(kdfPadBuf);
        wipeBuffer(kdfU);
        wipeBuffer(kdfT);
    }

    private void prepareHmacKey(byte[] keyBuf, short keyOff, short keyLen) {
        wipeBuffer(kdfKeyBlock);
        if (keyLen > HMAC_BLOCK_SIZE) {
            sha256.reset();
            sha256.doFinal(keyBuf, keyOff, keyLen, kdfKeyBlock, (short) 0);
        } else if (keyLen > (short) 0) {
            Util.arrayCopyNonAtomic(keyBuf, keyOff, kdfKeyBlock, (short) 0, keyLen);
        }
    }

    private void pbkdf2Block(byte[] salt, short saltLen, byte blockIndex, byte[] outT) {
        // U1 = HMAC(key, salt || INT_32_BE(blockIndex))
        hmacStartInner();
        sha256.update(salt, (short) 0, saltLen);
        scratchBlock[(short) 0] = (byte) 0;
        scratchBlock[(short) 1] = (byte) 0;
        scratchBlock[(short) 2] = (byte) 0;
        scratchBlock[(short) 3] = blockIndex;
        sha256.doFinal(scratchBlock, (short) 0, (short) 4, kdfU, (short) 0);
        hmacFinishOuter(kdfU);

        Util.arrayCopyNonAtomic(kdfU, (short) 0, outT, (short) 0, SHA256_LEN);

        for (short iter = (short) 1; iter < KDF_ITERATIONS; iter++) {
            hmacStartInner();
            sha256.doFinal(kdfU, (short) 0, SHA256_LEN, kdfU, (short) 0);
            hmacFinishOuter(kdfU);
            for (short j = (short) 0; j < SHA256_LEN; j++) {
                outT[j] ^= kdfU[j];
            }
        }
    }

    private void hmacStartInner() {
        for (short i = (short) 0; i < HMAC_BLOCK_SIZE; i++) {
            kdfPadBuf[i] = (byte) (kdfKeyBlock[i] ^ HMAC_IPAD);
        }
        sha256.reset();
        sha256.update(kdfPadBuf, (short) 0, HMAC_BLOCK_SIZE);
    }

    private void hmacFinishOuter(byte[] innerHash32) {
        for (short i = (short) 0; i < HMAC_BLOCK_SIZE; i++) {
            kdfPadBuf[i] = (byte) (kdfKeyBlock[i] ^ HMAC_OPAD);
        }
        sha256.reset();
        sha256.update(kdfPadBuf, (short) 0, HMAC_BLOCK_SIZE);
        sha256.doFinal(innerHash32, (short) 0, SHA256_LEN, innerHash32, (short) 0);
    }

    private void computeMac(byte[] macKeyBuf, short macKeyOff,
                            byte[] data, short dataOff, short dataLen,
                            byte[] out, short outOff) {
        sha256.reset();
        sha256.update(macKeyBuf, macKeyOff, DEK_MAC_LENGTH);
        sha256.doFinal(data, dataOff, dataLen, out, outOff);
    }

    private static boolean constantTimeEquals(byte[] a, short aOff, byte[] b, short bOff, short len) {
        byte diff = (byte) 0;
        for (short i = (short) 0; i < len; i++) {
            diff |= (byte) (a[(short) (aOff + i)] ^ b[(short) (bOff + i)]);
        }
        return diff == (byte) 0;
    }

    private static void wipeBuffer(byte[] buf) {
        if (buf != null && buf.length > 0) {
            Util.arrayFillNonAtomic(buf, (short) 0, (short) buf.length, (byte) 0);
        }
    }

    // ------------------------------------------------------------------
    // Host-side snapshot persistence helpers (no JavaCard ThreadLocal needed)
    // ------------------------------------------------------------------

    public byte[] exportKdfSalt() {
        byte[] copy = new byte[wrappedDekInitialized ? KDF_SALT_LENGTH : 0];
        if (copy.length > 0) {
            System.arraycopy(kdfSalt, 0, copy, 0, KDF_SALT_LENGTH);
        }
        return copy;
    }

    public byte[] exportWrappedDek() {
        byte[] copy = new byte[wrappedDekInitialized ? WRAPPED_DEK_LENGTH : 0];
        if (copy.length > 0) {
            System.arraycopy(wrappedDek, 0, copy, 0, WRAPPED_DEK_LENGTH);
        }
        return copy;
    }

    public void restoreKeyMaterial(byte[] restoredSalt, byte[] restoredWrappedDek) {
        clearSessionKeys();
        if (restoredSalt != null && restoredSalt.length == KDF_SALT_LENGTH
                && restoredWrappedDek != null && restoredWrappedDek.length == WRAPPED_DEK_LENGTH) {
            System.arraycopy(restoredSalt, 0, kdfSalt, 0, KDF_SALT_LENGTH);
            System.arraycopy(restoredWrappedDek, 0, wrappedDek, 0, WRAPPED_DEK_LENGTH);
            wrappedDekInitialized = true;
        } else {
            wrappedDekInitialized = false;
        }
    }

    /**
     * Migrates a legacy unencrypted snapshot (V1-V4) on an arbitrary host thread using JCA
     * with the exact same PBKDF2-HMAC-SHA256 + AES-128-CBC + SHA-256 MAC format as on-card.
     * Leaves the runtime session keys locked until VERIFY_PIN is called.
     *
     * @return array of [encryptedProfileBytes, encryptedPhotoBytes]
     */
    public byte[][] migrateLegacySnapshotHost(byte[] pinBytes, byte[] cardId,
                                              byte[] plainProfile, byte[] plainPhoto) {
        clearSessionKeys();
        if (pinBytes == null || pinBytes.length == 0) {
            wrappedDekInitialized = false;
            return new byte[][]{new byte[0], new byte[0]};
        }
        try {
            java.security.SecureRandom rng = new java.security.SecureRandom();
            byte[] salt = new byte[KDF_SALT_LENGTH];
            byte[] dek = new byte[DEK_TOTAL_LENGTH];
            rng.nextBytes(salt);
            rng.nextBytes(dek);

            byte[] saltCombined = new byte[KDF_SALT_LENGTH + CardConstants.CARD_ID_LENGTH];
            System.arraycopy(salt, 0, saltCombined, 0, KDF_SALT_LENGTH);
            if (cardId != null) {
                System.arraycopy(cardId, 0, saltCombined, KDF_SALT_LENGTH,
                        Math.min(cardId.length, CardConstants.CARD_ID_LENGTH));
            }

            byte[] kek = pbkdf2Host(pinBytes, saltCombined, KDF_ITERATIONS, DEK_TOTAL_LENGTH);
            byte[] kekAes = java.util.Arrays.copyOfRange(kek, 0, DEK_AES_LENGTH);
            byte[] kekMac = java.util.Arrays.copyOfRange(kek, DEK_AES_LENGTH, DEK_TOTAL_LENGTH);
            byte[] dekAes = java.util.Arrays.copyOfRange(dek, 0, DEK_AES_LENGTH);
            byte[] dekMac = java.util.Arrays.copyOfRange(dek, DEK_AES_LENGTH, DEK_TOTAL_LENGTH);

            byte[] wrapped = encryptHost(dek, kekAes, kekMac, rng);
            System.arraycopy(salt, 0, kdfSalt, 0, KDF_SALT_LENGTH);
            System.arraycopy(wrapped, 0, wrappedDek, 0, WRAPPED_DEK_LENGTH);
            wrappedDekInitialized = true;

            byte[] encProfile = (plainProfile != null && plainProfile.length > 0)
                    ? encryptHost(plainProfile, dekAes, dekMac, rng) : new byte[0];
            byte[] encPhoto = (plainPhoto != null && plainPhoto.length > 0)
                    ? encryptHost(plainPhoto, dekAes, dekMac, rng) : new byte[0];

            java.util.Arrays.fill(kek, (byte) 0);
            java.util.Arrays.fill(dek, (byte) 0);
            return new byte[][]{encProfile, encPhoto};
        } catch (Exception e) {
            throw new IllegalStateException("Legacy snapshot migration to PIN-derived key failed", e);
        }
    }

    private static byte[] pbkdf2Host(byte[] password, byte[] salt, int iterations, int outLen) throws Exception {
        javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA256");
        mac.init(new javax.crypto.spec.SecretKeySpec(password, "HmacSHA256"));
        byte[] out = new byte[outLen];
        int blocks = (outLen + 31) / 32;
        for (int b = 1; b <= blocks; b++) {
            mac.reset();
            mac.update(salt);
            mac.update(new byte[]{0, 0, 0, (byte) b});
            byte[] u = mac.doFinal();
            byte[] t = u.clone();
            for (int i = 1; i < iterations; i++) {
                mac.reset();
                u = mac.doFinal(u);
                for (int j = 0; j < t.length; j++) {
                    t[j] ^= u[j];
                }
            }
            int offset = (b - 1) * 32;
            System.arraycopy(t, 0, out, offset, Math.min(32, outLen - offset));
        }
        return out;
    }

    private static byte[] encryptHost(byte[] plain, byte[] aesKeyBytes, byte[] macKeyBytes,
                                      java.security.SecureRandom rng) throws Exception {
        byte[] iv = new byte[IV_LENGTH];
        rng.nextBytes(iv);
        javax.crypto.Cipher c = javax.crypto.Cipher.getInstance("AES/CBC/PKCS5Padding");
        c.init(javax.crypto.Cipher.ENCRYPT_MODE,
                new javax.crypto.spec.SecretKeySpec(aesKeyBytes, "AES"),
                new javax.crypto.spec.IvParameterSpec(iv));
        byte[] cipher = c.doFinal(plain);
        byte[] out = new byte[IV_LENGTH + cipher.length + MAC_LENGTH];
        System.arraycopy(iv, 0, out, 0, IV_LENGTH);
        System.arraycopy(cipher, 0, out, IV_LENGTH, cipher.length);
        java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
        md.update(macKeyBytes);
        md.update(out, 0, IV_LENGTH + cipher.length);
        byte[] tag = md.digest();
        System.arraycopy(tag, 0, out, IV_LENGTH + cipher.length, MAC_LENGTH);
        return out;
    }
}
