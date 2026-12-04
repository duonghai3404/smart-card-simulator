package com.smartcard.applet.manager;

import com.smartcard.applet.CardConstants;
import javacard.framework.ISOException;
import javacard.security.CryptoException;
import javacard.security.ECPrivateKey;
import javacard.security.ECPublicKey;
import javacard.security.KeyBuilder;
import javacard.security.KeyPair;

/**
 * Manages the on-card ECDSA P-256 key pair.
 */
public class KeyManager {

    private KeyPair keyPair;
    private ECPrivateKey privateKey;
    private ECPublicKey publicKey;
    private boolean keyGenerated;

    public KeyManager() {
        this.keyGenerated = false;
    }

    public boolean isKeyGenerated() {
        return keyGenerated;
    }

    public ECPrivateKey getPrivateKey() {
        return privateKey;
    }

    public void generateKeyPair() {
        if (keyGenerated) {
            ISOException.throwIt(CardConstants.SW_KEY_PAIR_ALREADY_INIT);
        }
        try {
            keyPair = new KeyPair(KeyPair.ALG_EC_FP, KeyBuilder.LENGTH_EC_FP_256);
            keyPair.genKeyPair();
            privateKey = (ECPrivateKey) keyPair.getPrivate();
            publicKey = (ECPublicKey) keyPair.getPublic();
            keyGenerated = true;
        } catch (CryptoException e) {
            ISOException.throwIt(CardConstants.SW_CONDITIONS_NOT_SATISFIED);
        }
    }

    public short writePublicKey(byte[] buffer, short offset) {
        if (!keyGenerated || publicKey == null) {
            ISOException.throwIt(CardConstants.SW_KEY_PAIR_NOT_INIT);
        }
        return publicKey.getW(buffer, offset);
    }

    public byte[] exportPrivateKeyS() {
        if (!keyGenerated || privateKey == null) {
            return new byte[0];
        }
        byte[] tmp = new byte[128];
        short sLen = privateKey.getS(tmp, (short) 0);
        byte[] sBytes = new byte[sLen];
        System.arraycopy(tmp, 0, sBytes, 0, sLen);
        return sBytes;
    }

    public byte[] exportPublicKeyW() {
        if (!keyGenerated || publicKey == null) {
            return new byte[0];
        }
        byte[] tmp = new byte[128];
        short wLen = publicKey.getW(tmp, (short) 0);
        byte[] wBytes = new byte[wLen];
        System.arraycopy(tmp, 0, wBytes, 0, wLen);
        return wBytes;
    }

    public void restoreKeyPair(boolean generated, byte[] sBytes, byte[] wBytes) {
        this.keyGenerated = generated;
        if (generated) {
            keyPair = new KeyPair(KeyPair.ALG_EC_FP, KeyBuilder.LENGTH_EC_FP_256);
            keyPair.genKeyPair();
            privateKey = (ECPrivateKey) keyPair.getPrivate();
            publicKey = (ECPublicKey) keyPair.getPublic();

            if (sBytes != null && sBytes.length > 0 && wBytes != null && wBytes.length > 0) {
                privateKey.setS(sBytes, (short) 0, (short) sBytes.length);
                publicKey.setW(wBytes, (short) 0, (short) wBytes.length);
            }
        } else {
            keyPair = null;
            privateKey = null;
            publicKey = null;
        }
    }
}
