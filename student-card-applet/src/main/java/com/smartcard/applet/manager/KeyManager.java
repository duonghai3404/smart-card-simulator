package com.smartcard.applet.manager;

import com.smartcard.applet.CardConstants;
import javacard.framework.ISOException;
import javacard.security.CryptoException;
import javacard.security.ECPrivateKey;
import javacard.security.ECPublicKey;
import javacard.security.KeyBuilder;
import javacard.security.KeyPair;
import javacard.security.RSAPrivateKey;
import javacard.security.RSAPublicKey;

/**
 * Manages the on-card ECDSA P-256 key pair (transaction signing) and the
 * optional RSA-1024 key pair (card authentication, INS 0x33/0x34/0x35).
 */
public class KeyManager {

    private KeyPair keyPair;
    private ECPrivateKey privateKey;
    private ECPublicKey publicKey;
    private boolean keyGenerated;

    private KeyPair rsaKeyPair;
    private RSAPrivateKey rsaPrivateKey;
    private RSAPublicKey rsaPublicKey;
    private boolean rsaKeyGenerated;

    public KeyManager() {
        this.keyGenerated = false;
        this.rsaKeyGenerated = false;
    }

    public boolean isKeyGenerated() {
        return keyGenerated;
    }

    public ECPrivateKey getPrivateKey() {
        return privateKey;
    }

    public boolean isRsaKeyGenerated() {
        return rsaKeyGenerated;
    }

    public RSAPrivateKey getRsaPrivateKey() {
        return rsaPrivateKey;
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

    // -------------------------------------------------------------
    // RSA card-authentication key pair (INS 0x35 / 0x33 / 0x34)
    // -------------------------------------------------------------

    public void generateRsaKeyPair() {
        if (rsaKeyGenerated) {
            ISOException.throwIt(CardConstants.SW_RSA_KEY_ALREADY_INIT);
        }
        try {
            rsaKeyPair = new KeyPair(KeyPair.ALG_RSA, CardConstants.RSA_KEY_SIZE_BITS);
            rsaKeyPair.genKeyPair();
            rsaPrivateKey = (RSAPrivateKey) rsaKeyPair.getPrivate();
            rsaPublicKey = (RSAPublicKey) rsaKeyPair.getPublic();
            rsaKeyGenerated = true;
        } catch (CryptoException e) {
            ISOException.throwIt(CardConstants.SW_UNSUPPORTED_CRYPTO);
        }
    }

    /**
     * Writes modulus then public exponent into buffer at offset.
     * Returns total bytes written (1 + modLen + 1 + expLen is assembled by the caller header).
     */
    public short writeRsaPublicKey(byte[] buffer, short offset) {
        if (!rsaKeyGenerated || rsaPublicKey == null) {
            ISOException.throwIt(CardConstants.SW_RSA_KEY_NOT_INIT);
        }
        short modLen = rsaPublicKey.getModulus(buffer, offset);
        short expOff = (short) (offset + modLen);
        buffer[expOff] = (byte) ((CardConstants.RSA_PUBLIC_EXPONENT >> 16) & 0xFF);
        buffer[(short) (expOff + 1)] = (byte) ((CardConstants.RSA_PUBLIC_EXPONENT >> 8) & 0xFF);
        buffer[(short) (expOff + 2)] = (byte) (CardConstants.RSA_PUBLIC_EXPONENT & 0xFF);
        return (short) (modLen + 3);
    }

    public short getRsaModulusLength() {
        if (!rsaKeyGenerated || rsaPublicKey == null) {
            ISOException.throwIt(CardConstants.SW_RSA_KEY_NOT_INIT);
        }
        return CardConstants.RSA_MODULUS_LEN;
    }

    public byte[] exportRsaPrivateKeyExponent() {
        if (!rsaKeyGenerated || rsaPrivateKey == null) {
            return new byte[0];
        }
        byte[] tmp = new byte[CardConstants.RSA_MODULUS_LEN];
        short len = rsaPrivateKey.getExponent(tmp, (short) 0);
        byte[] out = new byte[len];
        System.arraycopy(tmp, 0, out, 0, len);
        return out;
    }

    public byte[] exportRsaModulus() {
        if (!rsaKeyGenerated || rsaPublicKey == null) {
            return new byte[0];
        }
        byte[] tmp = new byte[CardConstants.RSA_MODULUS_LEN];
        short len = rsaPublicKey.getModulus(tmp, (short) 0);
        byte[] out = new byte[len];
        System.arraycopy(tmp, 0, out, 0, len);
        return out;
    }

    public byte[] exportRsaPublicExponent() {
        if (!rsaKeyGenerated) {
            return new byte[0];
        }
        byte[] out = new byte[3];
        out[0] = (byte) ((CardConstants.RSA_PUBLIC_EXPONENT >> 16) & 0xFF);
        out[1] = (byte) ((CardConstants.RSA_PUBLIC_EXPONENT >> 8) & 0xFF);
        out[2] = (byte) (CardConstants.RSA_PUBLIC_EXPONENT & 0xFF);
        return out;
    }

    public void restoreRsaKeyPair(boolean generated, byte[] privateExponent, byte[] modulus) {
        this.rsaKeyGenerated = generated;
        if (generated) {
            try {
                rsaKeyPair = new KeyPair(KeyPair.ALG_RSA, CardConstants.RSA_KEY_SIZE_BITS);
                rsaKeyPair.genKeyPair();
                rsaPrivateKey = (RSAPrivateKey) rsaKeyPair.getPrivate();
                rsaPublicKey = (RSAPublicKey) rsaKeyPair.getPublic();
                if (privateExponent != null && privateExponent.length > 0) {
                    rsaPrivateKey.setExponent(privateExponent, (short) 0, (short) privateExponent.length);
                }
                if (modulus != null && modulus.length > 0) {
                    rsaPublicKey.setModulus(modulus, (short) 0, (short) modulus.length);
                    rsaPrivateKey.setModulus(modulus, (short) 0, (short) modulus.length);
                }
                byte[] pubExp = new byte[3];
                pubExp[0] = (byte) ((CardConstants.RSA_PUBLIC_EXPONENT >> 16) & 0xFF);
                pubExp[1] = (byte) ((CardConstants.RSA_PUBLIC_EXPONENT >> 8) & 0xFF);
                pubExp[2] = (byte) (CardConstants.RSA_PUBLIC_EXPONENT & 0xFF);
                rsaPublicKey.setExponent(pubExp, (short) 0, (short) pubExp.length);
            } catch (CryptoException e) {
                rsaKeyGenerated = false;
                rsaKeyPair = null;
                rsaPrivateKey = null;
                rsaPublicKey = null;
            }
        } else {
            rsaKeyPair = null;
            rsaPrivateKey = null;
            rsaPublicKey = null;
        }
    }
}
