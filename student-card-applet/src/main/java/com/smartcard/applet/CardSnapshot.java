package com.smartcard.applet;

import java.util.Arrays;

/**
 * Host-side internal snapshot of a StudentCardApplet instance.
 * Never exposed over APDU commands; used strictly by Simulator persistence.
 */
public final class CardSnapshot {

    private final String appletAid;
    private final byte cardState;
    private final byte[] cardId;
    private final byte[] studentId;
    private final byte[] profileData;
    private final byte[] photoData;
    private final byte[] transactionCounter;
    private final boolean keyGenerated;
    private final byte[] privateKeyS;
    private final byte[] publicKeyW;
    private final byte[] pinBytes;
    private final byte pinTriesRemaining;
    private final boolean mustChangePin;
    private final boolean rsaKeyGenerated;
    private final byte[] rsaPrivateKeyExponent;
    private final byte[] rsaModulus;
    private final byte[] rsaPublicExponent;
    private final boolean dataEncrypted;
    private final byte[] kdfSalt;
    private final byte[] wrappedDek;
    private final int photoPlainLen;

    public CardSnapshot(String appletAid,
                        byte cardState,
                        byte[] cardId,
                        byte[] studentId,
                        byte[] profileData,
                        byte[] transactionCounter,
                        boolean keyGenerated,
                        byte[] privateKeyS,
                        byte[] publicKeyW,
                        byte[] pinBytes,
                        byte pinTriesRemaining) {
        this(appletAid, cardState, cardId, studentId, profileData, new byte[0],
                transactionCounter, keyGenerated, privateKeyS, publicKeyW, pinBytes, pinTriesRemaining, false);
    }

    public CardSnapshot(String appletAid,
                        byte cardState,
                        byte[] cardId,
                        byte[] studentId,
                        byte[] profileData,
                        byte[] photoData,
                        byte[] transactionCounter,
                        boolean keyGenerated,
                        byte[] privateKeyS,
                        byte[] publicKeyW,
                        byte[] pinBytes,
                        byte pinTriesRemaining) {
        this(appletAid, cardState, cardId, studentId, profileData, photoData,
                transactionCounter, keyGenerated, privateKeyS, publicKeyW, pinBytes, pinTriesRemaining, false);
    }

    public CardSnapshot(String appletAid,
                        byte cardState,
                        byte[] cardId,
                        byte[] studentId,
                        byte[] profileData,
                        byte[] photoData,
                        byte[] transactionCounter,
                        boolean keyGenerated,
                        byte[] privateKeyS,
                        byte[] publicKeyW,
                        byte[] pinBytes,
                        byte pinTriesRemaining,
                        boolean mustChangePin) {
        this(appletAid, cardState, cardId, studentId, profileData, photoData,
                transactionCounter, keyGenerated, privateKeyS, publicKeyW, pinBytes, pinTriesRemaining,
                mustChangePin, false, new byte[0], new byte[0], new byte[0]);
    }

    public CardSnapshot(String appletAid,
                        byte cardState,
                        byte[] cardId,
                        byte[] studentId,
                        byte[] profileData,
                        byte[] photoData,
                        byte[] transactionCounter,
                        boolean keyGenerated,
                        byte[] privateKeyS,
                        byte[] publicKeyW,
                        byte[] pinBytes,
                        byte pinTriesRemaining,
                        boolean mustChangePin,
                        boolean rsaKeyGenerated,
                        byte[] rsaPrivateKeyExponent,
                        byte[] rsaModulus,
                        byte[] rsaPublicExponent) {
        this(appletAid, cardState, cardId, studentId, profileData, photoData,
                transactionCounter, keyGenerated, privateKeyS, publicKeyW, pinBytes, pinTriesRemaining,
                mustChangePin, rsaKeyGenerated, rsaPrivateKeyExponent, rsaModulus, rsaPublicExponent,
                false, new byte[0], new byte[0], photoData == null ? 0 : photoData.length);
    }

    public CardSnapshot(String appletAid,
                        byte cardState,
                        byte[] cardId,
                        byte[] studentId,
                        byte[] profileData,
                        byte[] photoData,
                        byte[] transactionCounter,
                        boolean keyGenerated,
                        byte[] privateKeyS,
                        byte[] publicKeyW,
                        byte[] pinBytes,
                        byte pinTriesRemaining,
                        boolean mustChangePin,
                        boolean rsaKeyGenerated,
                        byte[] rsaPrivateKeyExponent,
                        byte[] rsaModulus,
                        byte[] rsaPublicExponent,
                        boolean dataEncrypted,
                        byte[] kdfSalt,
                        byte[] wrappedDek,
                        int photoPlainLen) {
        this.appletAid = appletAid;
        this.cardState = cardState;
        this.cardId = copyOrEmpty(cardId);
        this.studentId = copyOrEmpty(studentId);
        this.profileData = copyOrEmpty(profileData);
        this.photoData = copyOrEmpty(photoData);
        this.transactionCounter = copyOrEmpty(transactionCounter);
        this.keyGenerated = keyGenerated;
        this.privateKeyS = copyOrEmpty(privateKeyS);
        this.publicKeyW = copyOrEmpty(publicKeyW);
        this.pinBytes = copyOrEmpty(pinBytes);
        this.pinTriesRemaining = pinTriesRemaining;
        this.mustChangePin = mustChangePin;
        this.rsaKeyGenerated = rsaKeyGenerated;
        this.rsaPrivateKeyExponent = copyOrEmpty(rsaPrivateKeyExponent);
        this.rsaModulus = copyOrEmpty(rsaModulus);
        this.rsaPublicExponent = copyOrEmpty(rsaPublicExponent);
        this.dataEncrypted = dataEncrypted;
        this.kdfSalt = copyOrEmpty(kdfSalt);
        this.wrappedDek = copyOrEmpty(wrappedDek);
        this.photoPlainLen = photoPlainLen;
    }

    private static byte[] copyOrEmpty(byte[] src) {
        return src == null ? new byte[0] : Arrays.copyOf(src, src.length);
    }

    public String getAppletAid() {
        return appletAid;
    }

    public byte getCardState() {
        return cardState;
    }

    public byte[] getCardId() {
        return Arrays.copyOf(cardId, cardId.length);
    }

    public byte[] getStudentId() {
        return Arrays.copyOf(studentId, studentId.length);
    }

    public byte[] getProfileData() {
        return Arrays.copyOf(profileData, profileData.length);
    }

    public byte[] getPhotoData() {
        return Arrays.copyOf(photoData, photoData.length);
    }

    public byte[] getTransactionCounter() {
        return Arrays.copyOf(transactionCounter, transactionCounter.length);
    }

    public boolean isKeyGenerated() {
        return keyGenerated;
    }

    public byte[] getPrivateKeyS() {
        return Arrays.copyOf(privateKeyS, privateKeyS.length);
    }

    public byte[] getPublicKeyW() {
        return Arrays.copyOf(publicKeyW, publicKeyW.length);
    }

    public byte[] getPinBytes() {
        return Arrays.copyOf(pinBytes, pinBytes.length);
    }

    public byte getPinTriesRemaining() {
        return pinTriesRemaining;
    }

    public boolean isMustChangePin() {
        return mustChangePin;
    }

    public boolean isRsaKeyGenerated() {
        return rsaKeyGenerated;
    }

    public byte[] getRsaPrivateKeyExponent() {
        return Arrays.copyOf(rsaPrivateKeyExponent, rsaPrivateKeyExponent.length);
    }

    public byte[] getRsaModulus() {
        return Arrays.copyOf(rsaModulus, rsaModulus.length);
    }

    public byte[] getRsaPublicExponent() {
        return Arrays.copyOf(rsaPublicExponent, rsaPublicExponent.length);
    }

    public boolean isDataEncrypted() {
        return dataEncrypted;
    }

    public byte[] getKdfSalt() {
        return Arrays.copyOf(kdfSalt, kdfSalt.length);
    }

    public byte[] getWrappedDek() {
        return Arrays.copyOf(wrappedDek, wrappedDek.length);
    }

    public int getPhotoPlainLen() {
        return photoPlainLen;
    }

    @Override
    public String toString() {
        return "CardSnapshot{appletAid='" + appletAid + '\''
                + ", cardState=" + cardState
                + ", keyGenerated=" + keyGenerated
                + ", pinTriesRemaining=" + pinTriesRemaining
                + ", profileBytes=" + profileData.length
                + ", photoBytes=" + photoData.length
                + ", privateKey=[REDACTED], pin=[REDACTED]}";
    }
}
