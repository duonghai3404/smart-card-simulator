package com.smartcard.applet.manager;

import com.smartcard.applet.CardConstants;
import javacard.framework.ISOException;
import javacard.framework.Util;

/**
 * Manages the monotonic 32-bit unsigned big-endian transaction counter.
 */
public class CounterManager {

    private final byte[] transactionCounter;

    public CounterManager() {
        this.transactionCounter = new byte[(short) 4];
    }

    public void increment() {
        if (isMaxed()) {
            ISOException.throwIt(CardConstants.SW_COUNTER_OVERFLOW);
        }
        for (short i = (short) 3; i >= (short) 0; i--) {
            short val = (short) ((transactionCounter[i] & 0xFF) + 1);
            transactionCounter[i] = (byte) val;
            if (val <= (short) 0xFF) {
                break;
            }
        }
    }

    private boolean isMaxed() {
        return transactionCounter[0] == (byte) 0xFF
                && transactionCounter[1] == (byte) 0xFF
                && transactionCounter[2] == (byte) 0xFF
                && transactionCounter[3] == (byte) 0xFF;
    }

    public void copyTo(byte[] dest, short destOffset) {
        Util.arrayCopy(transactionCounter, (short) 0, dest, destOffset, (short) 4);
    }

    public byte[] exportCounter() {
        return transactionCounter;
    }

    public void restoreCounter(byte[] restoredCounter) {
        if (restoredCounter != null && restoredCounter.length == 4) {
            System.arraycopy(restoredCounter, 0, transactionCounter, 0, 4);
        }
    }
}
