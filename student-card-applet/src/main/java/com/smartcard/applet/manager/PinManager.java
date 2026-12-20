package com.smartcard.applet.manager;

import com.smartcard.applet.CardConstants;
import javacard.framework.ISOException;
import javacard.framework.OwnerPIN;
import javacard.framework.Util;

/**
 * Manages cardholder PIN verification, banking-grade PIN policy (numeric-only,
 * weak-PIN rejection, first-login mustChangePin enforcement), retries, and host-side backup.
 */
public class PinManager {

    private OwnerPIN pin;
    private boolean mustChangePin;
    // Host-side simulation backup only (never exposed via APDU)
    private final byte[] pinSnapshotBytes;
    private byte pinSnapshotLen;

    public PinManager() {
        this.pin = new OwnerPIN(CardConstants.PIN_MAX_ATTEMPTS, CardConstants.PIN_MAX_LENGTH);
        this.mustChangePin = false;
        this.pinSnapshotBytes = new byte[CardConstants.PIN_MAX_LENGTH];
        this.pinSnapshotLen = (byte) 0;
    }

    public void initializePin(byte[] buffer, short offset, byte pinLen) {
        validateNumericPin(buffer, offset, pinLen);
        pin.update(buffer, offset, pinLen);
        Util.arrayCopy(buffer, offset, pinSnapshotBytes, (short) 0, pinLen);
        pinSnapshotLen = pinLen;
        mustChangePin = true;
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

        validateStrongNewPin(buffer, newOffset, newPinLen);
        if (oldPinLen == newPinLen
                && Util.arrayCompare(buffer, oldOffset, buffer, newOffset, (short) (oldPinLen & 0xFF)) == (byte) 0) {
            ISOException.throwIt(CardConstants.SW_INVALID_PIN_FORMAT);
        }

        pin.update(buffer, newOffset, newPinLen);
        Util.arrayCopy(buffer, newOffset, pinSnapshotBytes, (short) 0, newPinLen);
        pinSnapshotLen = newPinLen;
        mustChangePin = false;
    }

    public void validateNumericPin(byte[] buffer, short offset, byte pinLen) {
        if (pinLen < CardConstants.PIN_MIN_LENGTH || pinLen > CardConstants.PIN_MAX_LENGTH) {
            ISOException.throwIt(CardConstants.SW_INVALID_PIN_FORMAT);
        }
        for (short i = (short) 0; i < (short) (pinLen & 0xFF); i++) {
            byte c = buffer[(short) (offset + i)];
            if (c < (byte) '0' || c > (byte) '9') {
                ISOException.throwIt(CardConstants.SW_INVALID_PIN_FORMAT);
            }
        }
    }

    /**
     * Banking PIN policy: must be 4-8 ASCII digits, not all identical (e.g. 0000, 111111),
     * and not a strictly sequential ascending/descending run (e.g. 1234, 123456, 654321).
     */
    public void validateStrongNewPin(byte[] buffer, short offset, byte pinLen) {
        validateNumericPin(buffer, offset, pinLen);
        short len = (short) (pinLen & 0xFF);

        boolean allSame = true;
        boolean ascending = true;
        boolean descending = true;
        for (short i = (short) 1; i < len; i++) {
            byte prev = buffer[(short) (offset + i - 1)];
            byte curr = buffer[(short) (offset + i)];
            if (curr != prev) {
                allSame = false;
            }
            if ((short) (curr - prev) != (short) 1) {
                ascending = false;
            }
            if ((short) (prev - curr) != (short) 1) {
                descending = false;
            }
        }
        if (allSame || ascending || descending) {
            ISOException.throwIt(CardConstants.SW_INVALID_PIN_FORMAT);
        }
    }

    public boolean isMustChangePin() {
        return mustChangePin;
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

    /**
     * Admin-only PIN reset (INS_RESET_PIN 0x23): replaces the cardholder PIN without requiring
     * the forgotten old PIN, resets tries to PIN_MAX_ATTEMPTS, and forces mustChangePin = true.
     */
    public void adminResetPin(byte[] buffer, short offset, byte pinLen) {
        validateNumericPin(buffer, offset, pinLen);
        pin.resetAndUnblock();
        pin.update(buffer, offset, pinLen);
        Util.arrayCopy(buffer, offset, pinSnapshotBytes, (short) 0, pinLen);
        pinSnapshotLen = pinLen;
        mustChangePin = true;
        // Validate in current admin session so BE can immediately re-provision profile & photo.
        pin.check(buffer, offset, pinLen);
    }

    public byte[] exportPinBytes() {
        byte[] copy = new byte[(short) (pinSnapshotLen & 0xFF)];
        if (copy.length > 0) {
            System.arraycopy(pinSnapshotBytes, 0, copy, 0, copy.length);
        }
        return copy;
    }

    public void restorePin(byte[] restoredPin, byte triesRemaining) {
        restorePin(restoredPin, triesRemaining, false);
    }

    public void restorePin(byte[] restoredPin, byte triesRemaining, boolean mustChangePin) {
        this.mustChangePin = mustChangePin;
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
