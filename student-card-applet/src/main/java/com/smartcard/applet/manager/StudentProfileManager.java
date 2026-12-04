package com.smartcard.applet.manager;

import com.smartcard.applet.CardConstants;
import javacard.framework.APDU;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.Util;

/**
 * Manages student TLV profile data and optional avatar photo storage on card.
 */
public class StudentProfileManager {

    private final byte[] profileData;
    private short profileLen;
    private final byte[] profileStaging;
    private short stagingProfileLen;

    private final byte[] photoData;
    private short photoLen;

    public StudentProfileManager() {
        this.profileData = new byte[CardConstants.PROFILE_MAX_LENGTH];
        this.profileLen = (short) 0;
        this.profileStaging = new byte[CardConstants.PROFILE_MAX_LENGTH];
        this.stagingProfileLen = (short) 0;
        this.photoData = new byte[CardConstants.PHOTO_MAX_LENGTH];
        this.photoLen = (short) 0;
    }

    public boolean isProfileInitialized() {
        return profileLen > (short) 0;
    }

    public void resetStaging() {
        stagingProfileLen = (short) 0;
    }

    public boolean hasPendingStaging() {
        return stagingProfileLen != (short) 0;
    }

    public void writeProfileChunk(byte[] buffer, short bytesRead, boolean isChained) {
        if (bytesRead <= (short) 0
                || (short) (stagingProfileLen + bytesRead) > CardConstants.PROFILE_MAX_LENGTH) {
            stagingProfileLen = (short) 0;
            ISOException.throwIt(CardConstants.SW_WRONG_LENGTH);
        }

        Util.arrayCopy(buffer, ISO7816.OFFSET_CDATA, profileStaging, stagingProfileLen, bytesRead);
        stagingProfileLen = (short) (stagingProfileLen + bytesRead);

        if (isChained) {
            return;
        }

        short totalLen = stagingProfileLen;
        stagingProfileLen = (short) 0;

        validateProfileTlv(profileStaging, (short) 0, totalLen);

        Util.arrayCopy(profileStaging, (short) 0, profileData, (short) 0, totalLen);
        profileLen = totalLen;
    }

    public short readProfileChunk(byte[] buffer, short offset) {
        if (profileLen == (short) 0) {
            ISOException.throwIt(CardConstants.SW_PROFILE_NOT_INIT);
        }
        if (offset < (short) 0 || offset > profileLen) {
            ISOException.throwIt(CardConstants.SW_WRONG_DATA);
        }

        short remaining = (short) (profileLen - offset);
        short chunkLen = remaining > CardConstants.PROFILE_CHUNK_SIZE
                ? CardConstants.PROFILE_CHUNK_SIZE
                : remaining;

        if (chunkLen > (short) 0) {
            Util.arrayCopy(profileData, offset, buffer, (short) 0, chunkLen);
        }
        return chunkLen;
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
        byte[] copy = new byte[profileLen];
        if (profileLen > 0) {
            System.arraycopy(profileData, 0, copy, 0, profileLen);
        }
        return copy;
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
            System.arraycopy(restoredProfile, 0, profileData, 0, profLen);
        }
        profileLen = (short) profLen;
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
