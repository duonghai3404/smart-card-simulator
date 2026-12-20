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
                context.getCryptoManager().clearSessionKeys();
                ISOException.throwIt(CardConstants.SW_AUTH_BLOCKED);
            }
            ISOException.throwIt((short) (0x63C0 | (triesLeft & 0x0F)));
        }
        context.getCryptoManager().unlockWithPin(
                buffer, (short) (ISO7816.OFFSET_CDATA + 1), (short) (pinLen & 0xFF), context.getCardId());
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
        context.getCryptoManager().rekeyForNewPin(
                buffer, oldPinOffset, (short) (oldPinLen & 0xFF),
                buffer, newPinOffset, (short) (newPinLen & 0xFF),
                context.getCardId());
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

    /**
     * Admin-only PIN reset (INS_RESET_PIN 0x23, scope: card:admin).
     * Resets OwnerPIN to the supplied temp PIN, unblocks card if BLOCKED, derives a new PIN-based
     * wrapping key K_pin + fresh DEK, unlocks session keys for immediate profile/photo re-provisioning,
     * and wipes old unrecoverable ciphertext while preserving ECDSA/RSA keys and transaction counter.
     */
    public void handleResetPin(APDU apdu) {
        context.getCardStateManager().ensureInitialized();
        if (context.getCardStateManager().getCardState() == CardConstants.STATE_TERMINATED) {
            ISOException.throwIt(CardConstants.SW_CARD_TERMINATED);
        }

        byte[] buffer = apdu.getBuffer();
        short bytesRead = apdu.setIncomingAndReceive();
        if (bytesRead < (short) 2) {
            ISOException.throwIt(CardConstants.SW_WRONG_LENGTH);
        }

        byte newPinLen = buffer[ISO7816.OFFSET_CDATA];
        short newPinOffset = (short) (ISO7816.OFFSET_CDATA + 1);
        if ((short) (1 + (short) (newPinLen & 0xFF)) != bytesRead) {
            ISOException.throwIt(CardConstants.SW_WRONG_LENGTH);
        }

        context.getPinManager().adminResetPin(buffer, newPinOffset, newPinLen);
        if (context.getCardStateManager().getCardState() == CardConstants.STATE_BLOCKED) {
            context.getCardStateManager().unblockCard(context.getKeyManager().isKeyGenerated());
        }

        context.getCryptoManager().initFromPin(
                buffer, newPinOffset, (short) (newPinLen & 0xFF), context.getCardId());
        context.getCryptoManager().unlockWithPin(
                buffer, newPinOffset, (short) (newPinLen & 0xFF), context.getCardId());
        context.getProfileManager().clearAllData();
    }
}
