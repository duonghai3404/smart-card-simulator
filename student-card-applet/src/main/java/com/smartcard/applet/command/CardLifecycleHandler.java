package com.smartcard.applet.command;

import com.smartcard.applet.CardConstants;
import javacard.framework.APDU;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.Util;

/**
 * Handles card initialization, info/status queries, capabilities, and lifecycle state transitions.
 */
public class CardLifecycleHandler {

    private final AppletContext context;

    public CardLifecycleHandler(AppletContext context) {
        this.context = context;
    }

    public void handleInitializeCard(APDU apdu) {
        context.getCardStateManager().ensureNotInitialized();

        byte[] buffer = apdu.getBuffer();
        short bytesRead = apdu.setIncomingAndReceive();
        short minHeader = (short) (1 + CardConstants.CARD_ID_LENGTH + 1 + 1);
        if (bytesRead < minHeader) {
            ISOException.throwIt(CardConstants.SW_WRONG_LENGTH);
        }

        short offset = ISO7816.OFFSET_CDATA;
        byte protocolVersion = buffer[offset];
        if (protocolVersion != CardConstants.PROTOCOL_VERSION) {
            ISOException.throwIt(CardConstants.SW_WRONG_DATA);
        }
        offset++;

        short cardIdOffset = offset;
        offset = (short) (offset + CardConstants.CARD_ID_LENGTH);

        byte studentIdLen = buffer[offset];
        short studentIdLenShort = (short) (studentIdLen & 0xFF);
        offset++;
        if (studentIdLenShort > CardConstants.STUDENT_ID_MAX_LENGTH) {
            ISOException.throwIt(CardConstants.SW_WRONG_DATA);
        }
        if (bytesRead < (short) (1 + CardConstants.CARD_ID_LENGTH + 1 + studentIdLenShort + 1)) {
            ISOException.throwIt(CardConstants.SW_WRONG_LENGTH);
        }
        short studentIdOffset = offset;
        offset = (short) (offset + studentIdLenShort);

        byte pinLen = buffer[offset];
        short pinLenShort = (short) (pinLen & 0xFF);
        offset++;
        if (bytesRead < (short) (1 + CardConstants.CARD_ID_LENGTH + 1 + studentIdLenShort + 1 + pinLenShort)) {
            ISOException.throwIt(CardConstants.SW_WRONG_LENGTH);
        }

        // Validate and initialize PIN first so cardId/studentId are not corrupted on invalid PIN
        context.getPinManager().initializePin(buffer, offset, pinLen);

        Util.arrayCopy(buffer, cardIdOffset, context.getCardId(), (short) 0, CardConstants.CARD_ID_LENGTH);
        Util.arrayCopy(buffer, studentIdOffset, context.getStudentId(), (short) 0, studentIdLenShort);
        context.setStudentIdLen(studentIdLen);

        context.getCardStateManager().markInitialized();
    }

    public void handleGetCardInfo(APDU apdu) {
        byte[] buffer = apdu.getBuffer();
        short offset = (short) 0;

        buffer[offset] = CardConstants.PROTOCOL_VERSION;
        offset++;
        buffer[offset] = context.getCardStateManager().getCardState();
        offset++;
        Util.arrayCopy(context.getCardId(), (short) 0, buffer, offset, CardConstants.CARD_ID_LENGTH);
        offset = (short) (offset + CardConstants.CARD_ID_LENGTH);
        byte stuLen = context.getStudentIdLen();
        buffer[offset] = stuLen;
        offset++;
        Util.arrayCopy(context.getStudentId(), (short) 0, buffer, offset, (short) (stuLen & 0xFF));
        offset = (short) (offset + (short) (stuLen & 0xFF));
        buffer[offset] = CardConstants.CREDENTIAL_VERSION;
        offset++;

        apdu.setOutgoingAndSend((short) 0, offset);
    }

    public void handleGetCardStatus(APDU apdu) {
        byte[] buffer = apdu.getBuffer();
        buffer[(short) 0] = context.getCardStateManager().getCardState();
        buffer[(short) 1] = context.getPinManager().isBlocked() ? (byte) 1 : (byte) 0;
        buffer[(short) 2] = context.getPinManager().getTriesRemaining();
        buffer[(short) 3] = context.getPinManager().isValidated() ? (byte) 1 : (byte) 0;
        buffer[(short) 4] = context.getKeyManager().isKeyGenerated() ? (byte) 1 : (byte) 0;
        buffer[(short) 5] = context.getProfileManager().isProfileInitialized() ? (byte) 1 : (byte) 0;

        apdu.setOutgoingAndSend((short) 0, (short) 6);
    }

    public void handleGetCardCapabilities(APDU apdu) {
        byte[] buffer = apdu.getBuffer();
        short caps = CardConstants.CAP_TRANSACTION_COUNTER;
        if (context.getSignatureManager().isSignerAvailable()) {
            caps = (short) (caps | CardConstants.CAP_ECDSA_P256 | CardConstants.CAP_SHA256);
        }
        if (context.getCryptoManager().isAesAvailable()) {
            caps = (short) (caps | CardConstants.CAP_AES);
        }

        buffer[(short) 0] = CardConstants.PROTOCOL_VERSION;
        buffer[(short) 1] = CardConstants.APPLET_VERSION_MAJOR;
        buffer[(short) 2] = CardConstants.APPLET_VERSION_MINOR;
        Util.setShort(buffer, (short) 3, caps);
        Util.setShort(buffer, (short) 5, CardConstants.SHORT_APDU_MAX_DATA_LEN);
        Util.setShort(buffer, (short) 7, CardConstants.SHORT_APDU_MAX_DATA_LEN);

        apdu.setOutgoingAndSend((short) 0, (short) 9);
    }

    public void handleBlockCard() {
        context.getCardStateManager().blockCard();
        context.getPinManager().reset();
    }

    public void handleUnblockCard(APDU apdu) {
        byte[] buffer = apdu.getBuffer();
        byte p1 = buffer[ISO7816.OFFSET_P1];
        if (p1 == (byte) 0x00) {
            context.getCardStateManager().unblockCard(context.getKeyManager().isKeyGenerated());
        } else if (p1 == (byte) 0x01) {
            context.getCardStateManager().reactivateCard(context.getKeyManager().isKeyGenerated());
        } else {
            ISOException.throwIt(CardConstants.SW_WRONG_DATA);
        }
        context.getPinManager().resetAndUnblock();
    }

    public void handleTerminateCard() {
        context.getCardStateManager().terminateCard();
        context.getPinManager().reset();
    }
}
