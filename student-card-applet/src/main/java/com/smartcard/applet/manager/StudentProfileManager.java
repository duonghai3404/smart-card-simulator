package com.smartcard.applet.manager;

import com.smartcard.applet.CardConstants;
import javacard.framework.APDU;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.Util;

/**
 * Manages student TLV profile data and avatar photo storage on card.
 * Both profile and photo are stored encrypted on-card with AES-128-CBC + SHA-256 MAC
 * using the card's DEK (unlocked solely in transient RAM by the PIN-derived K_pin).
 */
public class StudentProfileManager {

    private static final short WORK_BUFFER_LEN = (short) (CardConstants.PROFILE_MAX_LENGTH + CryptoManager.AES_BLOCK_SIZE);
    private static final short CIPHER_BUFFER_LEN = (short) (CardConstants.PROFILE_MAX_LENGTH + CryptoManager.ENCRYPTION_OVERHEAD);
    private static final short PHOTO_WORK_BUFFER_LEN = (short) (CardConstants.PHOTO_MAX_LENGTH + CryptoManager.AES_BLOCK_SIZE);
    private static final short PHOTO_CIPHER_BUFFER_LEN = (short) (CardConstants.PHOTO_MAX_LENGTH + CryptoManager.ENCRYPTION_OVERHEAD);

    private final CryptoManager cryptoManager;

    private final byte[] encryptedProfileData;
    private short encryptedProfileLen;
    private final byte[] profileStaging;
    private short stagingProfileLen;
    private final byte[] cryptoWorkBuffer;

    private final byte[] encryptedPhotoData;
    private short encryptedPhotoLen;
    private short photoPlainLen;
    private final byte[] photoStaging;
    private short stagingPhotoLen;
    private final byte[] photoWorkBuffer;

    public StudentProfileManager(CryptoManager cryptoManager) {
        this.cryptoManager = cryptoManager;
        this.encryptedProfileData = new byte[CIPHER_BUFFER_LEN];
        this.encryptedProfileLen = (short) 0;
        this.profileStaging = new byte[CardConstants.PROFILE_MAX_LENGTH];
        this.stagingProfileLen = (short) 0;
        this.cryptoWorkBuffer = new byte[WORK_BUFFER_LEN];

        this.encryptedPhotoData = new byte[PHOTO_CIPHER_BUFFER_LEN];
        this.encryptedPhotoLen = (short) 0;
        this.photoPlainLen = (short) 0;
        this.photoStaging = new byte[CardConstants.PHOTO_MAX_LENGTH];
        this.stagingPhotoLen = (short) 0;
        this.photoWorkBuffer = new byte[PHOTO_WORK_BUFFER_LEN];
    }

    public boolean isProfileInitialized() {
        return encryptedProfileLen > (short) 0;
    }

    public void resetStaging() {
        if (stagingProfileLen > (short) 0) {
            Util.arrayFillNonAtomic(profileStaging, (short) 0, stagingProfileLen, (byte) 0);
            stagingProfileLen = (short) 0;
        }
        if (stagingPhotoLen > (short) 0) {
            Util.arrayFillNonAtomic(photoStaging, (short) 0, stagingPhotoLen, (byte) 0);
            stagingPhotoLen = (short) 0;
        }
    }

    public boolean hasPendingStaging() {
        return stagingProfileLen != (short) 0;
    }

    /**
     * Clears encrypted profile and photo ciphertext when DEK is rotated during Admin PIN Reset
     * (the previous PIN-derived key K is forgotten, so old ciphertext is cryptographically unrecoverable).
     */
    public void clearAllData() {
        resetStaging();
        if (encryptedProfileLen > (short) 0) {
            Util.arrayFillNonAtomic(encryptedProfileData, (short) 0, encryptedProfileLen, (byte) 0);
            encryptedProfileLen = (short) 0;
        }
        if (encryptedPhotoLen > (short) 0) {
            Util.arrayFillNonAtomic(encryptedPhotoData, (short) 0, encryptedPhotoLen, (byte) 0);
            encryptedPhotoLen = (short) 0;
        }
        photoPlainLen = (short) 0;
    }

    public void writeProfileChunk(byte[] buffer, short bytesRead, boolean isChained) {
        if (bytesRead <= (short) 0
                || (short) (stagingProfileLen + bytesRead) > CardConstants.PROFILE_MAX_LENGTH) {
            resetStaging();
            ISOException.throwIt(CardConstants.SW_WRONG_LENGTH);
        }

        Util.arrayCopy(buffer, ISO7816.OFFSET_CDATA, profileStaging, stagingProfileLen, bytesRead);
        stagingProfileLen = (short) (stagingProfileLen + bytesRead);

        if (isChained) {
            return;
        }

        short totalLen = stagingProfileLen;
        try {
            validateProfileTlv(profileStaging, (short) 0, totalLen);
            encryptedProfileLen = cryptoManager.encrypt(
                    profileStaging, (short) 0, totalLen,
                    encryptedProfileData, (short) 0,
                    cryptoWorkBuffer);
        } finally {
            Util.arrayFillNonAtomic(profileStaging, (short) 0, totalLen, (byte) 0);
            stagingProfileLen = (short) 0;
        }
    }

    public short readProfileChunk(byte[] buffer, short offset) {
        if (encryptedProfileLen == (short) 0) {
            ISOException.throwIt(CardConstants.SW_PROFILE_NOT_INIT);
        }

        short plainLen = cryptoManager.decrypt(
                encryptedProfileData, (short) 0, encryptedProfileLen,
                cryptoWorkBuffer, (short) 0);
        try {
            if (offset < (short) 0 || offset > plainLen) {
                ISOException.throwIt(CardConstants.SW_WRONG_DATA);
            }

            short remaining = (short) (plainLen - offset);
            short chunkLen = remaining > CardConstants.PROFILE_CHUNK_SIZE
                    ? CardConstants.PROFILE_CHUNK_SIZE
                    : remaining;

            if (chunkLen > (short) 0) {
                Util.arrayCopy(cryptoWorkBuffer, offset, buffer, (short) 0, chunkLen);
            }
            return chunkLen;
        } finally {
            Util.arrayFillNonAtomic(cryptoWorkBuffer, (short) 0, WORK_BUFFER_LEN, (byte) 0);
        }
    }

    public void writePhotoChunk(byte[] buffer, short offset, short bytesRead) {
        writePhotoChunk(buffer, offset, bytesRead, false);
    }

    public void writePhotoChunk(byte[] buffer, short offset, short bytesRead, boolean isChained) {
        if (offset < (short) 0
                || bytesRead <= (short) 0
                || (short) (offset + bytesRead) > CardConstants.PHOTO_MAX_LENGTH) {
            if (stagingPhotoLen > (short) 0) {
                Util.arrayFillNonAtomic(photoStaging, (short) 0, stagingPhotoLen, (byte) 0);
                stagingPhotoLen = (short) 0;
            }
            ISOException.throwIt(CardConstants.SW_WRONG_LENGTH);
        }

        if (offset == (short) 0) {
            if (stagingPhotoLen > (short) 0) {
                Util.arrayFillNonAtomic(photoStaging, (short) 0, stagingPhotoLen, (byte) 0);
            }
            stagingPhotoLen = (short) 0;
        }

        Util.arrayCopy(buffer, ISO7816.OFFSET_CDATA, photoStaging, offset, bytesRead);
        short endOffset = (short) (offset + bytesRead);
        if (endOffset > stagingPhotoLen) {
            stagingPhotoLen = endOffset;
        }

        if (isChained) {
            return;
        }

        short totalLen = stagingPhotoLen;
        try {
            encryptedPhotoLen = cryptoManager.encrypt(
                    photoStaging, (short) 0, totalLen,
                    encryptedPhotoData, (short) 0,
                    photoWorkBuffer);
            photoPlainLen = totalLen;
        } finally {
            Util.arrayFillNonAtomic(photoStaging, (short) 0, totalLen, (byte) 0);
            Util.arrayFillNonAtomic(photoWorkBuffer, (short) 0, PHOTO_WORK_BUFFER_LEN, (byte) 0);
            stagingPhotoLen = (short) 0;
        }
    }

    public void readPhotoChunk(APDU apdu, short offset) {
        if (encryptedPhotoLen == (short) 0 || photoPlainLen == (short) 0) {
            ISOException.throwIt(CardConstants.SW_PHOTO_NOT_INIT);
        }
        short plainLen = cryptoManager.decrypt(
                encryptedPhotoData, (short) 0, encryptedPhotoLen,
                photoWorkBuffer, (short) 0);
        try {
            if (offset < (short) 0 || offset >= plainLen) {
                ISOException.throwIt(CardConstants.SW_WRONG_DATA);
            }

            short le = apdu.setOutgoing();
            short maxChunk = (le <= (short) 0 || le > CardConstants.PHOTO_CHUNK_SIZE)
                    ? CardConstants.PHOTO_CHUNK_SIZE
                    : le;
            short remaining = (short) (plainLen - offset);
            short chunkLen = remaining > maxChunk ? maxChunk : remaining;

            apdu.setOutgoingLength(chunkLen);
            apdu.sendBytesLong(photoWorkBuffer, offset, chunkLen);
        } finally {
            Util.arrayFillNonAtomic(photoWorkBuffer, (short) 0, PHOTO_WORK_BUFFER_LEN, (byte) 0);
        }
    }

    public short getPhotoLength() {
        return photoPlainLen;
    }

    public void clearPhoto() {
        if (encryptedPhotoLen > (short) 0) {
            Util.arrayFillNonAtomic(encryptedPhotoData, (short) 0, encryptedPhotoLen, (byte) 0);
        }
        if (stagingPhotoLen > (short) 0) {
            Util.arrayFillNonAtomic(photoStaging, (short) 0, stagingPhotoLen, (byte) 0);
        }
        encryptedPhotoLen = (short) 0;
        photoPlainLen = (short) 0;
        stagingPhotoLen = (short) 0;
    }

    public byte[] exportEncryptedProfileBytes() {
        byte[] copy = new byte[encryptedProfileLen];
        if (encryptedProfileLen > 0) {
            System.arraycopy(encryptedProfileData, 0, copy, 0, encryptedProfileLen);
        }
        return copy;
    }

    public byte[] exportEncryptedPhotoBytes() {
        byte[] copy = new byte[encryptedPhotoLen];
        if (encryptedPhotoLen > 0) {
            System.arraycopy(encryptedPhotoData, 0, copy, 0, encryptedPhotoLen);
        }
        return copy;
    }

    public int getPhotoPlainLen() {
        return photoPlainLen & 0xFFFF;
    }

    public void restoreEncryptedProfileAndPhoto(byte[] encProfile, byte[] encPhoto, int restoredPhotoPlainLen) {
        int profLen = encProfile == null ? 0 : Math.min(encProfile.length, CIPHER_BUFFER_LEN);
        if (profLen > 0) {
            System.arraycopy(encProfile, 0, encryptedProfileData, 0, profLen);
        }
        encryptedProfileLen = (short) profLen;
        stagingProfileLen = (short) 0;

        int pLen = encPhoto == null ? 0 : Math.min(encPhoto.length, PHOTO_CIPHER_BUFFER_LEN);
        if (pLen > 0) {
            System.arraycopy(encPhoto, 0, encryptedPhotoData, 0, pLen);
        }
        encryptedPhotoLen = (short) pLen;
        photoPlainLen = pLen > 0 ? (short) Math.min(restoredPhotoPlainLen, CardConstants.PHOTO_MAX_LENGTH) : (short) 0;
        stagingPhotoLen = (short) 0;
    }

    private void validateProfileTlv(byte[] buffer, short offset, short length) {
        if (length < (short) 3) {
            ISOException.throwIt(CardConstants.SW_WRONG_DATA);
        }
        if (buffer[offset] != CardConstants.PROFILE_SCHEMA_VERSION) {
            ISOException.throwIt(CardConstants.SW_WRONG_DATA);
        }

        short pos = (short) (offset + 1);
        short end = (short) (offset + length);
        while (pos < end) {
            if ((short) (pos + 2) > end) {
                ISOException.throwIt(CardConstants.SW_WRONG_DATA);
            }
            byte tag = buffer[pos];
            pos++;
            short fieldLen = (short) (buffer[pos] & 0xFF);
            pos++;
            if (!isSupportedProfileTag(tag) || (short) (pos + fieldLen) > end) {
                ISOException.throwIt(CardConstants.SW_WRONG_DATA);
            }
            pos = (short) (pos + fieldLen);
        }
    }

    private boolean isSupportedProfileTag(byte tag) {
        return tag >= CardConstants.PROFILE_TAG_STUDENT_CODE
                && tag <= CardConstants.PROFILE_TAG_CARD_SERIAL;
    }
}
