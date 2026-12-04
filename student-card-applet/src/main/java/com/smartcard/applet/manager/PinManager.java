package com.smartcard.applet.manager;

import com.smartcard.applet.CardConstants;
import javacard.framework.ISOException;
import javacard.framework.OwnerPIN;
import javacard.framework.Util;

/**
 * Manages cardholder PIN verification, retries, and host-side simulator backup.
 */
public class PinManager {

    private OwnerPIN pin;
    // Host-side simulation backup only (never exposed via APDU)
    private final byte[] pinSnapshotBytes;
    private byte pinSnapshotLen;

    public PinManager() {
        this.pin = new OwnerPIN(CardConstants.PIN_MAX_ATTEMPTS, CardConstants.PIN_MAX_LENGTH);
        this.pinSnapshotBytes = new byte[CardConstants.PIN_MAX_LENGTH];
        this.pinSnapshotLen = (byte) 0;
    }

    public void initializePin(byte[] buffer, short offset, byte pinLen) {
        validatePinLength(pinLen);
        pin.update(buffer, offset, pinLen);
        Util.arrayCopy(buffer, offset, pinSnapshotBytes, (short) 0, pinLen);
        pinSnapshotLen = pinLen;
    }

    public boolean verifyPin(byte[] buffer, short offset, byte pinLen) {
        if (pin.getTriesRemaining() == (byte) 0) {
            ISOException.throwIt(CardConstants.SW_AUTH_BLOCKED);
        }
        return pin.check(buffer, offset, pinLen);
    }

    public void changePin(byte[] buffer, short oldOffset, byte oldPinLen,
                          short newOffset, byte newPinLen, CardStateManager stateManager) {
        if (!verifyPin(buffer, oldOffset, oldPinLen)) {
            byte triesLeft = pin.getTriesRemaining();
            if (triesLeft == (byte) 0) {
                stateManager.markBlocked();
                ISOException.throwIt(CardConstants.SW_AUTH_BLOCKED);
            }
            ISOException.throwIt((short) (0x63C0 | (triesLeft & 0x0F)));
        }

        validatePinLength(newPinLen);
        pin.update(buffer, newOffset, newPinLen);
        Util.arrayCopy(buffer, newOffset, pinSnapshotBytes, (short) 0, newPinLen);
        pinSnapshotLen = newPinLen;
    }

    public void validatePinLength(byte pinLen) {
        if (pinLen < CardConstants.PIN_MIN_LENGTH || pinLen > CardConstants.PIN_MAX_LENGTH) {
            ISOException.throwIt(CardConstants.SW_INVALID_PIN_FORMAT);
        }
    }

    public boolean isValidated() {
        return pin.isValidated();
    }

    public byte getTriesRemaining() {
        return pin.getTriesRemaining();
    }

    public boolean isBlocked() {
        return pin.getTriesRemaining() == (byte) 0;
    }

    public void reset() {
        pin.reset();
    }

    public void resetAndUnblock() {
        pin.resetAndUnblock();
    }

    public byte[] exportPinBytes() {
        byte[] copy = new byte[(short) (pinSnapshotLen & 0xFF)];
        if (copy.length > 0) {
            System.arraycopy(pinSnapshotBytes, 0, copy, 0, copy.length);
        }
        return copy;
    }

    public void restorePin(byte[] restoredPin, byte triesRemaining) {
        pin = new OwnerPIN(CardConstants.PIN_MAX_ATTEMPTS, CardConstants.PIN_MAX_LENGTH);
        if (restoredPin != null
                && restoredPin.length >= CardConstants.PIN_MIN_LENGTH
                && restoredPin.length <= CardConstants.PIN_MAX_LENGTH) {
            pin.update(restoredPin, (short) 0, (byte) restoredPin.length);
            System.arraycopy(restoredPin, 0, pinSnapshotBytes, 0, restoredPin.length);
            pinSnapshotLen = (byte) restoredPin.length;

            int desiredTries = Math.max(0, Math.min(CardConstants.PIN_MAX_ATTEMPTS, triesRemaining));
            byte[] wrongDummy = new byte[]{0x00};
            while ((pin.getTriesRemaining() & 0xFF) > desiredTries) {
                pin.check(wrongDummy, (short) 0, (byte) 1);
            }
        } else {
            pinSnapshotLen = (byte) 0;
        }
    }
}
