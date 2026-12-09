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
        if (context.getPinManager().isBlocked()) {
            ISOException.throwIt(CardConstants.SW_AUTH_BLOCKED);
        }

        byte[] buffer = apdu.getBuffer();
        apdu.setIncomingAndReceive();
        byte pinLen = buffer[ISO7816.OFFSET_CDATA];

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
        apdu.setIncomingAndReceive();
        short offset = ISO7816.OFFSET_CDATA;

        byte oldPinLen = buffer[offset];
        short oldPinOffset = (short) (offset + 1);
        offset = (short) (oldPinOffset + (short) (oldPinLen & 0xFF));

        byte newPinLen = buffer[offset];
        short newPinOffset = (short) (offset + 1);

        context.getPinManager().changePin(
                buffer, oldPinOffset, oldPinLen, newPinOffset, newPinLen, context.getCardStateManager());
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
