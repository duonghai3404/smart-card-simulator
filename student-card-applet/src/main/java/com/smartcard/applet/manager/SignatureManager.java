package com.smartcard.applet.manager;

import com.smartcard.applet.CardConstants;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.Util;
import javacard.security.CryptoException;
import javacard.security.Signature;

/**
 * Handles ECDSA SHA-256 transaction signing and DER-to-raw R||S conversion.
 */
public class SignatureManager {

    private static final short TRANSIENT_BUF_LEN = (short) 256;
    // Domain separation prefix "SSC:AUTH:V1" (11 bytes ASCII) prevents cross-protocol replay with SIGN_TRANSACTION
    private static final byte[] AUTH_DOMAIN_PREFIX = {
            (byte) 'S', (byte) 'S', (byte) 'C', (byte) ':',
            (byte) 'A', (byte) 'U', (byte) 'T', (byte) 'H',
            (byte) ':', (byte) 'V', (byte) '1'
    };

    private final byte[] transientBuffer;
    private Signature signer;

    public SignatureManager() {
        this.transientBuffer = JCSystem.makeTransientByteArray(TRANSIENT_BUF_LEN, JCSystem.CLEAR_ON_DESELECT);
        try {
            this.signer = Signature.getInstance(Signature.ALG_ECDSA_SHA_256, false);
        } catch (CryptoException e) {
            this.signer = null;
        }
    }

    public boolean isSignerAvailable() {
        return signer != null;
    }

    public short signTransaction(byte[] apduBuffer, short bytesRead,
                                 KeyManager keyManager, CounterManager counterManager) {
        if (!keyManager.isKeyGenerated() || signer == null) {
            ISOException.throwIt(CardConstants.SW_KEY_PAIR_NOT_INIT);
        }
        if (bytesRead != CardConstants.RAW_TRANSACTION_PAYLOAD_LEN) {
            ISOException.throwIt(CardConstants.SW_INVALID_TRANSACTION_PAYLOAD);
        }

        counterManager.increment();

        Util.arrayCopy(apduBuffer, ISO7816.OFFSET_CDATA, transientBuffer, (short) 0,
                CardConstants.RAW_TRANSACTION_PAYLOAD_LEN);
        counterManager.copyTo(transientBuffer, CardConstants.RAW_TRANSACTION_PAYLOAD_LEN);

        signer.init(keyManager.getPrivateKey(), Signature.MODE_SIGN);
        short derLen = signer.sign(transientBuffer, (short) 0, CardConstants.SIGNED_PAYLOAD_LEN,
                transientBuffer, (short) 120);

        counterManager.copyTo(apduBuffer, (short) 0);
        apduBuffer[(short) 4] = (byte) CardConstants.RAW_SIGNATURE_LEN;
        derToRaw(transientBuffer, (short) 120, derLen, apduBuffer, (short) 5);

        return (short) (4 + 1 + CardConstants.RAW_SIGNATURE_LEN);
    }

    /**
     * Signs an authentication challenge without requiring PIN (for attendance / access control).
     * Signed message (63 bytes): "SSC:AUTH:V1"(11B) || cardId(16B) || challenge(32B) || counter(4B).
     * Response (69 bytes): counter(4B) || 0x40(1B) || raw R||S (64B).
     */
    public short authenticateCard(byte[] apduBuffer, short bytesRead, byte[] cardId,
                                  KeyManager keyManager, CounterManager counterManager) {
        if (!keyManager.isKeyGenerated() || signer == null) {
            ISOException.throwIt(CardConstants.SW_KEY_PAIR_NOT_INIT);
        }
        if (bytesRead != CardConstants.AUTH_CHALLENGE_LEN) {
            ISOException.throwIt(CardConstants.SW_INVALID_TRANSACTION_PAYLOAD);
        }

        counterManager.increment();

        short offset = (short) 0;
        short prefixLen = (short) AUTH_DOMAIN_PREFIX.length;
        Util.arrayCopy(AUTH_DOMAIN_PREFIX, (short) 0, transientBuffer, offset, prefixLen);
        offset = (short) (offset + prefixLen);

        Util.arrayCopy(cardId, (short) 0, transientBuffer, offset, CardConstants.CARD_ID_LENGTH);
        offset = (short) (offset + CardConstants.CARD_ID_LENGTH);

        Util.arrayCopy(apduBuffer, ISO7816.OFFSET_CDATA, transientBuffer, offset, CardConstants.AUTH_CHALLENGE_LEN);
        offset = (short) (offset + CardConstants.AUTH_CHALLENGE_LEN);

        counterManager.copyTo(transientBuffer, offset);
        short signedLen = (short) (offset + (short) 4); // 11 + 16 + 32 + 4 = 63 bytes

        signer.init(keyManager.getPrivateKey(), Signature.MODE_SIGN);
        short derLen = signer.sign(transientBuffer, (short) 0, signedLen,
                transientBuffer, signedLen);

        counterManager.copyTo(apduBuffer, (short) 0);
        apduBuffer[(short) 4] = (byte) CardConstants.RAW_SIGNATURE_LEN;
        derToRaw(transientBuffer, signedLen, derLen, apduBuffer, (short) 5);

        return (short) (4 + 1 + CardConstants.RAW_SIGNATURE_LEN);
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
}
