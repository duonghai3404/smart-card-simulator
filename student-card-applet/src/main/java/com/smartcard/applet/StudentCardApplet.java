package com.smartcard.applet;

import javacard.framework.*;
import javacard.security.*;

public class StudentCardApplet extends Applet {

    private byte cardState;
    private OwnerPIN pin;

    private byte[] cardId;
    private byte[] studentId;
    private byte studentIdLen;
    private byte[] profileData;
    private short profileLen;
    private byte[] profileStaging;
    private short stagingProfileLen;
    private byte[] photoData;
    private short photoLen;

    private KeyPair keyPair;
    private ECPrivateKey privateKey;
    private ECPublicKey publicKey;
    private boolean isKeyGenerated;

    private byte[] transactionCounter;
    private Signature signer;

    private byte[] transientBuffer;
    private static final short TRANSIENT_BUF_LEN = (short) 256;

    // Host-side simulation backup only (never exposed via APDU)
    private byte[] pinSnapshotBytes;
    private byte pinSnapshotLen;

    protected StudentCardApplet() {
        cardState = CardConstants.STATE_UNINITIALIZED;
        pin = new OwnerPIN(CardConstants.PIN_MAX_ATTEMPTS, CardConstants.PIN_MAX_LENGTH);

        cardId = new byte[CardConstants.CARD_ID_LENGTH];
        studentId = new byte[CardConstants.STUDENT_ID_MAX_LENGTH];
        studentIdLen = (byte) 0;
        profileData = new byte[CardConstants.PROFILE_MAX_LENGTH];
        profileLen = (short) 0;
        profileStaging = new byte[CardConstants.PROFILE_MAX_LENGTH];
        stagingProfileLen = (short) 0;
        photoData = new byte[CardConstants.PHOTO_MAX_LENGTH];
        photoLen = (short) 0;

        transactionCounter = new byte[(short) 4];
        isKeyGenerated = false;
        pinSnapshotBytes = new byte[CardConstants.PIN_MAX_LENGTH];
        pinSnapshotLen = (byte) 0;

        transientBuffer = JCSystem.makeTransientByteArray(TRANSIENT_BUF_LEN, JCSystem.CLEAR_ON_DESELECT);

        try {
            signer = Signature.getInstance(Signature.ALG_ECDSA_SHA_256, false);
        } catch (CryptoException e) {
            signer = null;
        }
    }

    public static void install(byte[] bArray, short bOffset, byte bLength) {
        StudentCardApplet applet = new StudentCardApplet();
        if (bLength == (byte) 0 || bArray[bOffset] == (byte) 0) {
            applet.register();
        } else {
            applet.register(bArray, (short) (bOffset + 1), bArray[bOffset]);
        }
        AppletLifecycleHook.notifyInstalled(applet);
    }

    @Override
    public boolean select() {
        pin.reset();
        stagingProfileLen = (short) 0;
        return true;
    }

    @Override
    public void deselect() {
        pin.reset();
        stagingProfileLen = (short) 0;
    }

    @Override
    public void process(APDU apdu) {
        if (selectingApplet()) {
            return;
        }

        byte[] buffer = apdu.getBuffer();
        byte cla = buffer[ISO7816.OFFSET_CLA];
        byte ins = buffer[ISO7816.OFFSET_INS];

        if (cla != CardConstants.CLA_PROPRIETARY
                && !(cla == CardConstants.CLA_PROPRIETARY_CHAIN
                        && (ins == CardConstants.INS_SET_PROFILE || ins == CardConstants.INS_WRITE_PHOTO))) {
            stagingProfileLen = (short) 0;
            ISOException.throwIt(CardConstants.SW_CLA_NOT_SUPPORTED);
        }

        if (ins != CardConstants.INS_SET_PROFILE && stagingProfileLen != (short) 0) {
            stagingProfileLen = (short) 0;
        }

        switch (ins) {
            case CardConstants.INS_INITIALIZE_CARD:
                handleInitializeCard(apdu);
                break;
            case CardConstants.INS_GET_CARD_INFO:
                handleGetCardInfo(apdu);
                break;
            case CardConstants.INS_GET_CARD_STATUS:
                handleGetCardStatus(apdu);
                break;
            case CardConstants.INS_VERIFY_PIN:
                handleVerifyPin(apdu);
                break;
            case CardConstants.INS_CHANGE_PIN:
                handleChangePin(apdu);
                break;
            case CardConstants.INS_GET_PIN_STATUS:
                handleGetPinStatus(apdu);
                break;
            case CardConstants.INS_GENERATE_KEY_PAIR:
                handleGenerateKeyPair(apdu);
                break;
            case CardConstants.INS_GET_PUBLIC_KEY:
                handleGetPublicKey(apdu);
                break;
            case CardConstants.INS_GET_TRANSACTION_COUNTER:
                handleGetTransactionCounter(apdu);
                break;
            case CardConstants.INS_SET_PROFILE:
                handleSetProfile(apdu);
                break;
            case CardConstants.INS_GET_PROFILE:
                handleGetProfile(apdu);
                break;
            case CardConstants.INS_WRITE_PHOTO:
                handleWritePhoto(apdu);
                break;
            case CardConstants.INS_READ_PHOTO:
                handleReadPhoto(apdu);
                break;
            case CardConstants.INS_GET_PHOTO_INFO:
                handleGetPhotoInfo(apdu);
                break;
            case CardConstants.INS_CLEAR_PHOTO:
                handleClearPhoto();
                break;
            case CardConstants.INS_SIGN_TRANSACTION:
                handleSignTransaction(apdu);
                break;
            default:
                ISOException.throwIt(CardConstants.SW_INS_NOT_SUPPORTED);
        }
    }

    private void handleInitializeCard(APDU apdu) {
        if (cardState != CardConstants.STATE_UNINITIALIZED) {
            ISOException.throwIt(CardConstants.SW_CARD_ALREADY_INIT);
        }

        byte[] buffer = apdu.getBuffer();
        apdu.setIncomingAndReceive();
        short offset = ISO7816.OFFSET_CDATA;

        offset++; // protocolVersion
        Util.arrayCopy(buffer, offset, cardId, (short) 0, CardConstants.CARD_ID_LENGTH);
        offset = (short) (offset + CardConstants.CARD_ID_LENGTH);

        studentIdLen = buffer[offset];
        offset++;
        if ((short) (studentIdLen & 0xFF) > CardConstants.STUDENT_ID_MAX_LENGTH) {
            ISOException.throwIt(CardConstants.SW_WRONG_DATA);
        }
        Util.arrayCopy(buffer, offset, studentId, (short) 0, (short) (studentIdLen & 0xFF));
        offset = (short) (offset + (short) (studentIdLen & 0xFF));

        byte pinLen = buffer[offset];
        offset++;
        if (pinLen < CardConstants.PIN_MIN_LENGTH || pinLen > CardConstants.PIN_MAX_LENGTH) {
            ISOException.throwIt(CardConstants.SW_INVALID_PIN_FORMAT);
        }
        pin.update(buffer, offset, pinLen);
        Util.arrayCopy(buffer, offset, pinSnapshotBytes, (short) 0, pinLen);
        pinSnapshotLen = pinLen;

        cardState = CardConstants.STATE_INITIALIZED;
    }

    private void handleGetCardInfo(APDU apdu) {
        byte[] buffer = apdu.getBuffer();
        short offset = (short) 0;

        buffer[offset] = CardConstants.PROTOCOL_VERSION;
        offset++;
        buffer[offset] = cardState;
        offset++;
        Util.arrayCopy(cardId, (short) 0, buffer, offset, CardConstants.CARD_ID_LENGTH);
        offset = (short) (offset + CardConstants.CARD_ID_LENGTH);
        buffer[offset] = studentIdLen;
        offset++;
        Util.arrayCopy(studentId, (short) 0, buffer, offset, (short) (studentIdLen & 0xFF));
        offset = (short) (offset + (short) (studentIdLen & 0xFF));
        buffer[offset] = CardConstants.CREDENTIAL_VERSION;
        offset++;

        apdu.setOutgoingAndSend((short) 0, offset);
    }

    private void handleGetCardStatus(APDU apdu) {
        byte[] buffer = apdu.getBuffer();
        buffer[(short) 0] = cardState;
        buffer[(short) 1] = pin.getTriesRemaining() == (byte) 0 ? (byte) 1 : (byte) 0;
        buffer[(short) 2] = pin.getTriesRemaining();
        buffer[(short) 3] = pin.isValidated() ? (byte) 1 : (byte) 0;
        buffer[(short) 4] = isKeyGenerated ? (byte) 1 : (byte) 0;
        buffer[(short) 5] = (byte) 0;

        apdu.setOutgoingAndSend((short) 0, (short) 6);
    }

    private void handleVerifyPin(APDU apdu) {
        if (cardState == CardConstants.STATE_UNINITIALIZED) {
            ISOException.throwIt(CardConstants.SW_CARD_NOT_INITIALIZED);
        }
        if (pin.getTriesRemaining() == (byte) 0) {
            ISOException.throwIt(CardConstants.SW_AUTH_BLOCKED);
        }

        byte[] buffer = apdu.getBuffer();
        apdu.setIncomingAndReceive();
        byte pinLen = buffer[ISO7816.OFFSET_CDATA];

        if (!pin.check(buffer, (short) (ISO7816.OFFSET_CDATA + 1), pinLen)) {
            byte triesLeft = pin.getTriesRemaining();
            if (triesLeft == (byte) 0) {
                cardState = CardConstants.STATE_BLOCKED;
                ISOException.throwIt(CardConstants.SW_AUTH_BLOCKED);
            }
            ISOException.throwIt((short) (0x63C0 | (triesLeft & 0x0F)));
        }
    }

    private void handleChangePin(APDU apdu) {
        if (cardState == CardConstants.STATE_UNINITIALIZED) {
            ISOException.throwIt(CardConstants.SW_CARD_NOT_INITIALIZED);
        }
        if (cardState == CardConstants.STATE_TERMINATED) {
            ISOException.throwIt(CardConstants.SW_CARD_TERMINATED);
        }
        if (cardState == CardConstants.STATE_BLOCKED || pin.getTriesRemaining() == (byte) 0) {
            ISOException.throwIt(CardConstants.SW_AUTH_BLOCKED);
        }

        byte[] buffer = apdu.getBuffer();
        apdu.setIncomingAndReceive();
        short offset = ISO7816.OFFSET_CDATA;

        byte oldPinLen = buffer[offset];
        offset++;
        if (!pin.check(buffer, offset, oldPinLen)) {
            byte triesLeft = pin.getTriesRemaining();
            if (triesLeft == (byte) 0) {
                cardState = CardConstants.STATE_BLOCKED;
                ISOException.throwIt(CardConstants.SW_AUTH_BLOCKED);
            }
            ISOException.throwIt((short) (0x63C0 | (triesLeft & 0x0F)));
        }
        offset = (short) (offset + (short) (oldPinLen & 0xFF));

        byte newPinLen = buffer[offset];
        offset++;
        if (newPinLen < CardConstants.PIN_MIN_LENGTH || newPinLen > CardConstants.PIN_MAX_LENGTH) {
            ISOException.throwIt(CardConstants.SW_INVALID_PIN_FORMAT);
        }

        pin.update(buffer, offset, newPinLen);
        Util.arrayCopy(buffer, offset, pinSnapshotBytes, (short) 0, newPinLen);
        pinSnapshotLen = newPinLen;
    }

    private void handleGetPinStatus(APDU apdu) {
        byte[] buffer = apdu.getBuffer();
        buffer[(short) 0] = (cardState != CardConstants.STATE_UNINITIALIZED) ? (byte) 1 : (byte) 0;
        buffer[(short) 1] = pin.isValidated() ? (byte) 1 : (byte) 0;
        buffer[(short) 2] = pin.getTriesRemaining();
        buffer[(short) 3] = pin.getTriesRemaining() == (byte) 0 ? (byte) 1 : (byte) 0;

        apdu.setOutgoingAndSend((short) 0, (short) 4);
    }

    private void handleGenerateKeyPair(APDU apdu) {
        if (cardState == CardConstants.STATE_UNINITIALIZED) {
            ISOException.throwIt(CardConstants.SW_CARD_NOT_INITIALIZED);
        }
        if (isKeyGenerated) {
            ISOException.throwIt(CardConstants.SW_KEY_PAIR_ALREADY_INIT);
        }

        try {
            keyPair = new KeyPair(KeyPair.ALG_EC_FP, KeyBuilder.LENGTH_EC_FP_256);
            keyPair.genKeyPair();
            privateKey = (ECPrivateKey) keyPair.getPrivate();
            publicKey = (ECPublicKey) keyPair.getPublic();
            isKeyGenerated = true;
            cardState = CardConstants.STATE_ACTIVE;
        } catch (CryptoException e) {
            ISOException.throwIt(CardConstants.SW_CONDITIONS_NOT_SATISFIED);
        }
    }

    private void handleGetPublicKey(APDU apdu) {
        if (!isKeyGenerated) {
            ISOException.throwIt(CardConstants.SW_KEY_PAIR_NOT_INIT);
        }

        byte[] buffer = apdu.getBuffer();
        buffer[(short) 0] = CardConstants.ALG_ECDSA_P256;
        buffer[(short) 1] = (byte) CardConstants.EC_PUBLIC_KEY_UNCOMPRESSED_LEN;

        short pubKeyLen = publicKey.getW(buffer, (short) 2);
        apdu.setOutgoingAndSend((short) 0, (short) (2 + pubKeyLen));
    }

    private void handleGetTransactionCounter(APDU apdu) {
        byte[] buffer = apdu.getBuffer();
        Util.arrayCopy(transactionCounter, (short) 0, buffer, (short) 0, (short) 4);
        apdu.setOutgoingAndSend((short) 0, (short) 4);
    }

    private void ensureCardAccessible() {
        if (cardState == CardConstants.STATE_UNINITIALIZED) {
            ISOException.throwIt(CardConstants.SW_CARD_NOT_INITIALIZED);
        }
        if (cardState == CardConstants.STATE_BLOCKED) {
            ISOException.throwIt(CardConstants.SW_CARD_BLOCKED);
        }
        if (cardState == CardConstants.STATE_TERMINATED) {
            ISOException.throwIt(CardConstants.SW_CARD_TERMINATED);
        }
    }

    private void ensureProfileAccessAllowed() {
        ensureCardAccessible();
        if (!pin.isValidated()) {
            ISOException.throwIt(CardConstants.SW_SECURITY_STATUS_NOT_SATISFIED);
        }
    }

    private void handleSetProfile(APDU apdu) {
        ensureProfileAccessAllowed();

        byte[] buffer = apdu.getBuffer();
        boolean isChained = (buffer[ISO7816.OFFSET_CLA] == CardConstants.CLA_PROPRIETARY_CHAIN);
        short bytesRead = apdu.setIncomingAndReceive();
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

    /**
     * Validates student profile TLV layout:
     * version(1B = 0x01) + one or more [tag(1B) | len(1B) | value(len bytes)].
     */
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

    private void handleGetProfile(APDU apdu) {
        ensureCardAccessible();

        if (profileLen == (short) 0) {
            ISOException.throwIt(CardConstants.SW_PROFILE_NOT_INIT);
        }

        byte[] buffer = apdu.getBuffer();
        short offset = (short) (((buffer[ISO7816.OFFSET_P1] & 0xFF) << 8)
                | (buffer[ISO7816.OFFSET_P2] & 0xFF));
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
        apdu.setOutgoingAndSend((short) 0, chunkLen);
    }

    private void handleWritePhoto(APDU apdu) {
        ensureProfileAccessAllowed();

        byte[] buffer = apdu.getBuffer();
        short offset = Util.makeShort(buffer[ISO7816.OFFSET_P1], buffer[ISO7816.OFFSET_P2]);
        short bytesRead = apdu.setIncomingAndReceive();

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

    private void handleReadPhoto(APDU apdu) {
        ensureCardAccessible();

        if (photoLen == (short) 0) {
            ISOException.throwIt(CardConstants.SW_PHOTO_NOT_INIT);
        }

        byte[] buffer = apdu.getBuffer();
        short offset = Util.makeShort(buffer[ISO7816.OFFSET_P1], buffer[ISO7816.OFFSET_P2]);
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

    private void handleGetPhotoInfo(APDU apdu) {
        ensureCardAccessible();

        byte[] buffer = apdu.getBuffer();
        Util.setShort(buffer, (short) 0, photoLen);
        apdu.setOutgoingAndSend((short) 0, (short) 2);
    }

    private void handleClearPhoto() {
        ensureProfileAccessAllowed();
        photoLen = (short) 0;
    }

    private void handleSignTransaction(APDU apdu) {
        if (cardState != CardConstants.STATE_ACTIVE) {
            ISOException.throwIt(CardConstants.SW_CONDITIONS_NOT_SATISFIED);
        }
        if (!pin.isValidated()) {
            ISOException.throwIt(CardConstants.SW_SECURITY_STATUS_NOT_SATISFIED);
        }
        if (!isKeyGenerated || signer == null) {
            ISOException.throwIt(CardConstants.SW_KEY_PAIR_NOT_INIT);
        }

        byte[] buffer = apdu.getBuffer();
        short bytesRead = apdu.setIncomingAndReceive();

        if (bytesRead != CardConstants.RAW_TRANSACTION_PAYLOAD_LEN) {
            ISOException.throwIt(CardConstants.SW_INVALID_TRANSACTION_PAYLOAD);
        }

        incrementCounter();

        Util.arrayCopy(buffer, ISO7816.OFFSET_CDATA, transientBuffer, (short) 0, CardConstants.RAW_TRANSACTION_PAYLOAD_LEN);
        Util.arrayCopy(transactionCounter, (short) 0, transientBuffer, CardConstants.RAW_TRANSACTION_PAYLOAD_LEN, (short) 4);

        signer.init(privateKey, Signature.MODE_SIGN);
        short derLen = signer.sign(transientBuffer, (short) 0, CardConstants.SIGNED_PAYLOAD_LEN,
                transientBuffer, (short) 120);

        Util.arrayCopy(transactionCounter, (short) 0, buffer, (short) 0, (short) 4);
        buffer[(short) 4] = (byte) CardConstants.RAW_SIGNATURE_LEN;

        derToRaw(transientBuffer, (short) 120, derLen, buffer, (short) 5);

        apdu.setOutgoingAndSend((short) 0, (short) (4 + 1 + CardConstants.RAW_SIGNATURE_LEN));
    }

    private void incrementCounter() {
        for (short i = (short) 3; i >= (short) 0; i--) {
            short val = (short) ((transactionCounter[i] & 0xFF) + 1);
            transactionCounter[i] = (byte) val;
            if (val <= (short) 0xFF) {
                break;
            }
        }
    }

    private void derToRaw(byte[] der, short derOff, short derLen, byte[] raw, short rawOff) {
        Util.arrayFillNonAtomic(raw, rawOff, (short) 64, (byte) 0);

        short offset = (short) (derOff + 2);

        // R
        offset++; // skip 0x02
        short rLen = (short) (der[offset] & 0xFF);
        offset++;
        short rSrcOff = offset;
        short rActualLen = rLen;
        if (der[rSrcOff] == (byte) 0x00 && rActualLen > (short) 32) {
            rSrcOff++;
            rActualLen--;
        }
        short rDstOff = (short) (rawOff + (short) (32 - rActualLen));
        Util.arrayCopy(der, rSrcOff, raw, rDstOff, rActualLen);
        offset = (short) (offset + rLen);

        // S
        offset++; // skip 0x02
        short sLen = (short) (der[offset] & 0xFF);
        offset++;
        short sSrcOff = offset;
        short sActualLen = sLen;
        if (der[sSrcOff] == (byte) 0x00 && sActualLen > (short) 32) {
            sSrcOff++;
            sActualLen--;
        }
        short sDstOff = (short) (rawOff + (short) 32 + (short) (32 - sActualLen));
        Util.arrayCopy(der, sSrcOff, raw, sDstOff, sActualLen);
    }

    /**
     * Exports internal card state for simulator host persistence.
     */
    public CardSnapshot exportSnapshot(String appletAid) {
        byte[] stuCopy = new byte[(short) (studentIdLen & 0xFF)];
        if (stuCopy.length > 0) {
            System.arraycopy(studentId, 0, stuCopy, 0, stuCopy.length);
        }

        byte[] profCopy = new byte[profileLen];
        if (profileLen > 0) {
            System.arraycopy(profileData, 0, profCopy, 0, profileLen);
        }

        byte[] photoCopy = new byte[photoLen];
        if (photoLen > 0) {
            System.arraycopy(photoData, 0, photoCopy, 0, photoLen);
        }

        byte[] sBytes = new byte[0];
        byte[] wBytes = new byte[0];
        if (isKeyGenerated && privateKey != null && publicKey != null) {
            byte[] tmp = new byte[128];
            short sLen = privateKey.getS(tmp, (short) 0);
            sBytes = new byte[sLen];
            System.arraycopy(tmp, 0, sBytes, 0, sLen);

            short wLen = publicKey.getW(tmp, (short) 0);
            wBytes = new byte[wLen];
            System.arraycopy(tmp, 0, wBytes, 0, wLen);
        }

        byte[] pinCopy = new byte[(short) (pinSnapshotLen & 0xFF)];
        if (pinCopy.length > 0) {
            System.arraycopy(pinSnapshotBytes, 0, pinCopy, 0, pinCopy.length);
        }

        return new CardSnapshot(
                appletAid,
                cardState,
                cardId,
                stuCopy,
                profCopy,
                photoCopy,
                transactionCounter,
                isKeyGenerated,
                sBytes,
                wBytes,
                pinCopy,
                pin.getTriesRemaining()
        );
    }

    /**
     * Restores internal card state from a host snapshot after simulator recreation.
     */
    public void restoreSnapshot(CardSnapshot snapshot) {
        if (snapshot == null) {
            return;
        }

        byte[] restoredCardId = snapshot.getCardId();
        if (restoredCardId.length == CardConstants.CARD_ID_LENGTH) {
            System.arraycopy(restoredCardId, 0, cardId, 0, CardConstants.CARD_ID_LENGTH);
        }

        byte[] restoredStuId = snapshot.getStudentId();
        int stuLen = Math.min(restoredStuId.length, CardConstants.STUDENT_ID_MAX_LENGTH);
        System.arraycopy(restoredStuId, 0, studentId, 0, stuLen);
        studentIdLen = (byte) stuLen;

        byte[] restoredProfile = snapshot.getProfileData();
        int profLen = Math.min(restoredProfile.length, CardConstants.PROFILE_MAX_LENGTH);
        System.arraycopy(restoredProfile, 0, profileData, 0, profLen);
        profileLen = (short) profLen;
        stagingProfileLen = (short) 0;

        byte[] restoredPhoto = snapshot.getPhotoData();
        int restoredPhotoLen = Math.min(restoredPhoto.length, CardConstants.PHOTO_MAX_LENGTH);
        System.arraycopy(restoredPhoto, 0, photoData, 0, restoredPhotoLen);
        photoLen = (short) restoredPhotoLen;

        byte[] restoredCounter = snapshot.getTransactionCounter();
        if (restoredCounter.length == 4) {
            System.arraycopy(restoredCounter, 0, transactionCounter, 0, 4);
        }

        byte[] restoredPin = snapshot.getPinBytes();
        pin = new OwnerPIN(CardConstants.PIN_MAX_ATTEMPTS, CardConstants.PIN_MAX_LENGTH);
        if (restoredPin.length >= CardConstants.PIN_MIN_LENGTH
                && restoredPin.length <= CardConstants.PIN_MAX_LENGTH) {
            pin.update(restoredPin, (short) 0, (byte) restoredPin.length);
            System.arraycopy(restoredPin, 0, pinSnapshotBytes, 0, restoredPin.length);
            pinSnapshotLen = (byte) restoredPin.length;

            int desiredTries = Math.max(0, Math.min(CardConstants.PIN_MAX_ATTEMPTS, snapshot.getPinTriesRemaining()));
            byte[] wrongDummy = new byte[]{0x00}; // length 1 never matches valid 4..8 byte PIN
            while ((pin.getTriesRemaining() & 0xFF) > desiredTries) {
                pin.check(wrongDummy, (short) 0, (byte) 1);
            }
        } else {
            pinSnapshotLen = (byte) 0;
        }

        isKeyGenerated = snapshot.isKeyGenerated();
        if (isKeyGenerated) {
            keyPair = new KeyPair(KeyPair.ALG_EC_FP, KeyBuilder.LENGTH_EC_FP_256);
            keyPair.genKeyPair();
            privateKey = (ECPrivateKey) keyPair.getPrivate();
            publicKey = (ECPublicKey) keyPair.getPublic();

            byte[] sBytes = snapshot.getPrivateKeyS();
            byte[] wBytes = snapshot.getPublicKeyW();
            if (sBytes.length > 0 && wBytes.length > 0) {
                privateKey.setS(sBytes, (short) 0, (short) sBytes.length);
                publicKey.setW(wBytes, (short) 0, (short) wBytes.length);
            }
        } else {
            keyPair = null;
            privateKey = null;
            publicKey = null;
        }

        cardState = snapshot.getCardState();
    }
}
