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

    private final byte[] transientBuffer;
    private Signature signer;
    private Signature rsaSigner;

    public SignatureManager() {
        this.transientBuffer = JCSystem.makeTransientByteArray(TRANSIENT_BUF_LEN, JCSystem.CLEAR_ON_DESELECT);
        try {
            this.signer = Signature.getInstance(Signature.ALG_ECDSA_SHA_256, false);
        } catch (CryptoException e) {
            this.signer = null;
        }
        try {
            this.rsaSigner = Signature.getInstance(Signature.ALG_RSA_SHA_256_PKCS1, false);
        } catch (CryptoException e) {
            this.rsaSigner = null;
        }
    }

    public boolean isSignerAvailable() {
        return signer != null;
    }

    public boolean isRsaSignerAvailable() {
        return rsaSigner != null;
    }

    /**
     * Signs an arbitrary challenge with the card RSA key (SHA-256 with RSA, PKCS#1 v1.5).
     * Used by AUTHENTICATE_CARD (INS 0x34) for card authentication.
     * The challenge is first copied to the transient buffer so the signature can safely
     * overwrite the APDU buffer from offset 0. Returns signature length (128 for RSA-1024).
     */
    public short signRsaChallenge(KeyManager keyManager, byte[] data, short dataOff, short dataLen,
                                  byte[] out, short outOff) {
        if (!keyManager.isRsaKeyGenerated() || rsaSigner == null) {
            ISOException.throwIt(CardConstants.SW_RSA_KEY_NOT_INIT);
        }
        Util.arrayCopy(data, dataOff, transientBuffer, (short) 0, dataLen);
        rsaSigner.init(keyManager.getRsaPrivateKey(), Signature.MODE_SIGN);
        return rsaSigner.sign(transientBuffer, (short) 0, dataLen, out, outOff);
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
