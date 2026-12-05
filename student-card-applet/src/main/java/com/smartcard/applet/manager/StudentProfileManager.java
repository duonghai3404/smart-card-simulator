package com.smartcard.applet.manager;

import com.smartcard.applet.CardConstants;
import javacard.framework.APDU;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.Util;

/**
 * Manages student TLV profile data (stored encrypted with AES-128-CBC + SHA-256 MAC on-card)
 * and optional avatar photo storage on card.
 */
public class StudentProfileManager {

    private static final short WORK_BUFFER_LEN = (short) (CardConstants.PROFILE_MAX_LENGTH + CryptoManager.AES_BLOCK_SIZE);
    private static final short CIPHER_BUFFER_LEN = (short) (CardConstants.PROFILE_MAX_LENGTH + CryptoManager.ENCRYPTION_OVERHEAD);

    private final CryptoManager cryptoManager;

    private final byte[] encryptedProfileData;
    private short encryptedProfileLen;
    private final byte[] profileStaging;
    private short stagingProfileLen;
    private final byte[] cryptoWorkBuffer;

    private final byte[] photoData;
    private short photoLen;

    public StudentProfileManager(CryptoManager cryptoManager) {
        this.cryptoManager = cryptoManager;
        this.encryptedProfileData = new byte[CIPHER_BUFFER_LEN];
        this.encryptedProfileLen = (short) 0;
        this.profileStaging = new byte[CardConstants.PROFILE_MAX_LENGTH];
        this.stagingProfileLen = (short) 0;
        this.cryptoWorkBuffer = new byte[WORK_BUFFER_LEN];
        this.photoData = new byte[CardConstants.PHOTO_MAX_LENGTH];
        this.photoLen = (short) 0;
    }

    public boolean isProfileInitialized() {
        return encryptedProfileLen > (short) 0;
    }

    public void resetStaging() {
        if (stagingProfileLen > (short) 0) {
            Util.arrayFillNonAtomic(profileStaging, (short) 0, stagingProfileLen, (byte) 0);
            stagingProfileLen = (short) 0;
        }
    }

    public boolean hasPendingStaging() {
        return stagingProfileLen != (short) 0;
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
        if (offset < (short) 0
                || bytesRead <= (short) 0
                || (short) (offset + bytesRead) > CardConstants.PHOTO_MAX_LENGTH) {
            ISOException.throwIt(CardConstants.SW_WRONG_LENGTH);
        }

        if (offset == (short) 0) {
            photoLen = (short) 0;
        }

        Util.arrayCopy(buffer, ISO7816.OFFSET_CDATA, photoData, offset, bytesRead);
        short endOffset = (short) (offset + bytesRead);
        if (endOffset > photoLen) {
            photoLen = endOffset;
        }
    }

    public void readPhotoChunk(APDU apdu, short offset) {
        if (photoLen == (short) 0) {
            ISOException.throwIt(CardConstants.SW_PHOTO_NOT_INIT);
        }
        if (offset < (short) 0 || offset >= photoLen) {
            ISOException.throwIt(CardConstants.SW_WRONG_DATA);
        }

        short le = apdu.setOutgoing();
        short maxChunk = (le <= (short) 0 || le > CardConstants.PHOTO_CHUNK_SIZE)
                ? CardConstants.PHOTO_CHUNK_SIZE
                : le;
        short remaining = (short) (photoLen - offset);
        short chunkLen = remaining > maxChunk ? maxChunk : remaining;

        apdu.setOutgoingLength(chunkLen);
        apdu.sendBytesLong(photoData, offset, chunkLen);
    }

    public short getPhotoLength() {
        return photoLen;
    }

    public void clearPhoto() {
        photoLen = (short) 0;
    }

    public byte[] exportProfileBytes() {
        if (encryptedProfileLen == (short) 0) {
            return new byte[0];
        }
        short plainLen = cryptoManager.decrypt(
                encryptedProfileData, (short) 0, encryptedProfileLen,
                cryptoWorkBuffer, (short) 0);
        try {
            byte[] copy = new byte[plainLen];
            if (plainLen > 0) {
                System.arraycopy(cryptoWorkBuffer, 0, copy, 0, plainLen);
            }
            return copy;
        } finally {
            Util.arrayFillNonAtomic(cryptoWorkBuffer, (short) 0, WORK_BUFFER_LEN, (byte) 0);
        }
    }

    public byte[] exportPhotoBytes() {
        byte[] copy = new byte[photoLen];
        if (photoLen > 0) {
            System.arraycopy(photoData, 0, copy, 0, photoLen);
        }
        return copy;
    }

    public void restoreProfileAndPhoto(byte[] restoredProfile, byte[] restoredPhoto) {
        int profLen = restoredProfile == null ? 0 : Math.min(restoredProfile.length, CardConstants.PROFILE_MAX_LENGTH);
        if (profLen > 0) {
            encryptedProfileLen = cryptoManager.encrypt(
                    restoredProfile, (short) 0, (short) profLen,
                    encryptedProfileData, (short) 0,
                    cryptoWorkBuffer);
        } else {
            encryptedProfileLen = (short) 0;
        }
        stagingProfileLen = (short) 0;

        int pLen = restoredPhoto == null ? 0 : Math.min(restoredPhoto.length, CardConstants.PHOTO_MAX_LENGTH);
        if (pLen > 0) {
            System.arraycopy(restoredPhoto, 0, photoData, 0, pLen);
        }
        photoLen = (short) pLen;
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
                && tag <= CardConstants.PROFILE_TAG_ACADEMIC_YEAR;
    }
}
