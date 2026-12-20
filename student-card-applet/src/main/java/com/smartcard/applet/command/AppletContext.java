package com.smartcard.applet.command;

import com.smartcard.applet.CardConstants;
import com.smartcard.applet.CardSnapshot;
import com.smartcard.applet.manager.CardStateManager;
import com.smartcard.applet.manager.CounterManager;
import com.smartcard.applet.manager.CryptoManager;
import com.smartcard.applet.manager.KeyManager;
import com.smartcard.applet.manager.PinManager;
import com.smartcard.applet.manager.SignatureManager;
import com.smartcard.applet.manager.StudentProfileManager;

/**
 * Shared internal context holding all card managers and identity fields.
 */
public class AppletContext {

    private final CardStateManager cardStateManager;
    private final PinManager pinManager;
    private final KeyManager keyManager;
    private final CounterManager counterManager;
    private final SignatureManager signatureManager;
    private final CryptoManager cryptoManager;
    private final StudentProfileManager profileManager;

    private final byte[] cardId;
    private final byte[] studentId;
    private byte studentIdLen;

    public AppletContext() {
        this.cardStateManager = new CardStateManager();
        this.pinManager = new PinManager();
        this.keyManager = new KeyManager();
        this.counterManager = new CounterManager();
        this.signatureManager = new SignatureManager();
        this.cryptoManager = new CryptoManager();
        this.profileManager = new StudentProfileManager(cryptoManager);

        this.cardId = new byte[CardConstants.CARD_ID_LENGTH];
        this.studentId = new byte[CardConstants.STUDENT_ID_MAX_LENGTH];
        this.studentIdLen = (byte) 0;
    }

    public CardStateManager getCardStateManager() {
        return cardStateManager;
    }

    public PinManager getPinManager() {
        return pinManager;
    }

    public KeyManager getKeyManager() {
        return keyManager;
    }

    public CounterManager getCounterManager() {
        return counterManager;
    }

    public SignatureManager getSignatureManager() {
        return signatureManager;
    }

    public CryptoManager getCryptoManager() {
        return cryptoManager;
    }

    public StudentProfileManager getProfileManager() {
        return profileManager;
    }

    public byte[] getCardId() {
        return cardId;
    }

    public byte[] getStudentId() {
        return studentId;
    }

    public byte getStudentIdLen() {
        return studentIdLen;
    }

    public void setStudentIdLen(byte studentIdLen) {
        this.studentIdLen = studentIdLen;
    }

    public void onSessionReset() {
        pinManager.reset();
        cryptoManager.clearSessionKeys();
        profileManager.resetStaging();
    }

    public CardSnapshot exportSnapshot(String appletAid) {
        byte[] stuCopy = new byte[(short) (studentIdLen & 0xFF)];
        if (stuCopy.length > 0) {
            System.arraycopy(studentId, 0, stuCopy, 0, stuCopy.length);
        }

        return new CardSnapshot(
                appletAid,
                cardStateManager.getCardState(),
                cardId,
                stuCopy,
                profileManager.exportEncryptedProfileBytes(),
                profileManager.exportEncryptedPhotoBytes(),
                counterManager.exportCounter(),
                keyManager.isKeyGenerated(),
                keyManager.exportPrivateKeyS(),
                keyManager.exportPublicKeyW(),
                pinManager.exportPinBytes(),
                pinManager.getTriesRemaining(),
                pinManager.isMustChangePin(),
                keyManager.isRsaKeyGenerated(),
                keyManager.exportRsaPrivateKeyExponent(),
                keyManager.exportRsaModulus(),
                keyManager.exportRsaPublicExponent(),
                true,
                cryptoManager.exportKdfSalt(),
                cryptoManager.exportWrappedDek(),
                profileManager.getPhotoPlainLen()
        );
    }

    public void restoreSnapshot(CardSnapshot snapshot) {
        if (snapshot == null) {
            return;
        }

        byte[] restoredCardId = snapshot.getCardId();
        if (restoredCardId.length == CardConstants.CARD_ID_LENGTH) {
            System.arraycopy(restoredCardId, 0, cardId, 0, CardConstants.CARD_ID_LENGTH);
        }

        byte[] restoredStuId = snapshot.getStudentId();
        int stuLen = Math.min(restoredStuId.length, CardConstants.STUDENT_ID_MAX_LENGTH);
        System.arraycopy(restoredStuId, 0, studentId, 0, stuLen);
        studentIdLen = (byte) stuLen;

        if (snapshot.isDataEncrypted()) {
            cryptoManager.restoreKeyMaterial(snapshot.getKdfSalt(), snapshot.getWrappedDek());
            profileManager.restoreEncryptedProfileAndPhoto(
                    snapshot.getProfileData(), snapshot.getPhotoData(), snapshot.getPhotoPlainLen());
        } else {
            byte[] plainProfile = snapshot.getProfileData();
            byte[] plainPhoto = snapshot.getPhotoData();
            byte[][] migrated = cryptoManager.migrateLegacySnapshotHost(
                    snapshot.getPinBytes(), cardId, plainProfile, plainPhoto);
            profileManager.restoreEncryptedProfileAndPhoto(
                    migrated[0], migrated[1], plainPhoto == null ? 0 : plainPhoto.length);
        }

        counterManager.restoreCounter(snapshot.getTransactionCounter());
        pinManager.restorePin(snapshot.getPinBytes(), snapshot.getPinTriesRemaining(), snapshot.isMustChangePin());
        keyManager.restoreKeyPair(snapshot.isKeyGenerated(), snapshot.getPrivateKeyS(), snapshot.getPublicKeyW());
        keyManager.restoreRsaKeyPair(snapshot.isRsaKeyGenerated(),
                snapshot.getRsaPrivateKeyExponent(), snapshot.getRsaModulus());
        cardStateManager.setCardState(snapshot.getCardState());
    }
}
