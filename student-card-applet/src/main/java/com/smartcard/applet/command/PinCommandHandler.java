package com.smartcard.applet.command;

import com.smartcard.applet.CardConstants;
import javacard.framework.APDU;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;

/**
 * Handles PIN verification, PIN change, and PIN status APDU commands.
 */
public class PinCommandHandler {

    private final AppletContext context;

    public PinCommandHandler(AppletContext context) {
        this.context = context;
    }

    public void handleVerifyPin(APDU apdu) {
        context.getCardStateManager().ensureInitialized();
        byte cardState = context.getCardStateManager().getCardState();
        if (cardState == CardConstants.STATE_TERMINATED) {
            ISOException.throwIt(CardConstants.SW_CARD_TERMINATED);
        }
        if (context.getPinManager().isBlocked()) {
            ISOException.throwIt(CardConstants.SW_AUTH_BLOCKED);
        }
        if (cardState == CardConstants.STATE_BLOCKED) {
            ISOException.throwIt(CardConstants.SW_CARD_BLOCKED);
        }

        byte[] buffer = apdu.getBuffer();
        short bytesRead = apdu.setIncomingAndReceive();
        if (bytesRead < (short) 1) {
            ISOException.throwIt(CardConstants.SW_WRONG_LENGTH);
        }
        byte pinLen = buffer[ISO7816.OFFSET_CDATA];
        short pinLenShort = (short) (pinLen & 0xFF);
        if (bytesRead < (short) (1 + pinLenShort)) {
            ISOException.throwIt(CardConstants.SW_WRONG_LENGTH);
        }

        if (!context.getPinManager().verifyPin(buffer, (short) (ISO7816.OFFSET_CDATA + 1), pinLen)) {
            byte triesLeft = context.getPinManager().getTriesRemaining();
            if (triesLeft == (byte) 0) {
                context.getCardStateManager().markBlocked();
                ISOException.throwIt(CardConstants.SW_AUTH_BLOCKED);
            }
            ISOException.throwIt((short) (0x63C0 | (triesLeft & 0x0F)));
        }
    }

    public void handleChangePin(APDU apdu) {
        context.getCardStateManager().ensureInitialized();
        if (context.getCardStateManager().getCardState() == CardConstants.STATE_TERMINATED) {
            ISOException.throwIt(CardConstants.SW_CARD_TERMINATED);
        }
        if (context.getCardStateManager().getCardState() == CardConstants.STATE_BLOCKED
                || context.getPinManager().isBlocked()) {
            ISOException.throwIt(CardConstants.SW_AUTH_BLOCKED);
        }

        byte[] buffer = apdu.getBuffer();
        short bytesRead = apdu.setIncomingAndReceive();
        if (bytesRead < (short) 2) {
            ISOException.throwIt(CardConstants.SW_WRONG_LENGTH);
        }
        short offset = ISO7816.OFFSET_CDATA;

        byte oldPinLen = buffer[offset];
        short oldPinLenShort = (short) (oldPinLen & 0xFF);
        if (bytesRead < (short) (2 + oldPinLenShort)) {
            ISOException.throwIt(CardConstants.SW_WRONG_LENGTH);
        }
        short oldPinOffset = (short) (offset + 1);
        offset = (short) (oldPinOffset + oldPinLenShort);

        byte newPinLen = buffer[offset];
        short newPinLenShort = (short) (newPinLen & 0xFF);
        if (bytesRead < (short) (2 + oldPinLenShort + newPinLenShort)) {
            ISOException.throwIt(CardConstants.SW_WRONG_LENGTH);
        }
        short newPinOffset = (short) (offset + 1);

        context.getPinManager().changePin(
                buffer, oldPinOffset, oldPinLen, newPinOffset, newPinLen, context.getCardStateManager());
    }

    /**
     * Admin-authorized PIN reset (INS = 0x23):
     * Data = [newPinLen (1B)][newPin ASCII digits (4..8B)].
     * Resets PIN, unblocks PIN/card if BLOCKED, and sets mustChangePin = true.
     */
    public void handleResetPin(APDU apdu) {
        context.getCardStateManager().ensureInitialized();
        byte cardState = context.getCardStateManager().getCardState();
        if (cardState == CardConstants.STATE_TERMINATED) {
            ISOException.throwIt(CardConstants.SW_CARD_TERMINATED);
        }

        byte[] buffer = apdu.getBuffer();
        short bytesRead = apdu.setIncomingAndReceive();
        if (bytesRead < (short) 1) {
            ISOException.throwIt(CardConstants.SW_WRONG_LENGTH);
        }
        byte pinLen = buffer[ISO7816.OFFSET_CDATA];
        short pinLenShort = (short) (pinLen & 0xFF);
        if (bytesRead < (short) (1 + pinLenShort)) {
            ISOException.throwIt(CardConstants.SW_WRONG_LENGTH);
        }

        context.getPinManager().adminResetPin(buffer, (short) (ISO7816.OFFSET_CDATA + 1), pinLen);
        if (cardState == CardConstants.STATE_BLOCKED) {
            context.getCardStateManager().unblockCard(context.getKeyManager().isKeyGenerated());
        }
    }

    public void handleGetPinStatus(APDU apdu) {
        byte[] buffer = apdu.getBuffer();
        buffer[(short) 0] = !context.getCardStateManager().isUninitialized() ? (byte) 1 : (byte) 0;
        buffer[(short) 1] = context.getPinManager().isValidated() ? (byte) 1 : (byte) 0;
        buffer[(short) 2] = context.getPinManager().getTriesRemaining();
        buffer[(short) 3] = context.getPinManager().isBlocked() ? (byte) 1 : (byte) 0;
        buffer[(short) 4] = context.getPinManager().isMustChangePin() ? (byte) 1 : (byte) 0;

        apdu.setOutgoingAndSend((short) 0, (short) 5);
    }
}
