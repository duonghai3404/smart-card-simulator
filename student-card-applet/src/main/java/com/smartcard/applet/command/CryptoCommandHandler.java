package com.smartcard.applet.command;

import com.smartcard.applet.CardConstants;
import javacard.framework.APDU;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;

/**
 * Handles key generation, public key export, transaction counter, and transaction signing.
 */
public class CryptoCommandHandler {

    private final AppletContext context;

    public CryptoCommandHandler(AppletContext context) {
        this.context = context;
    }

    public void handleGenerateKeyPair() {
        context.getCardStateManager().ensureInitialized();
        context.getKeyManager().generateKeyPair();
        context.getCardStateManager().markActive();
    }

    public void handleGetPublicKey(APDU apdu) {
        byte[] buffer = apdu.getBuffer();
        buffer[(short) 0] = CardConstants.ALG_ECDSA_P256;
        buffer[(short) 1] = (byte) CardConstants.EC_PUBLIC_KEY_UNCOMPRESSED_LEN;

        short pubKeyLen = context.getKeyManager().writePublicKey(buffer, (short) 2);
        apdu.setOutgoingAndSend((short) 0, (short) (2 + pubKeyLen));
    }

    public void handleGetTransactionCounter(APDU apdu) {
        byte[] buffer = apdu.getBuffer();
        context.getCounterManager().copyTo(buffer, (short) 0);
        apdu.setOutgoingAndSend((short) 0, (short) 4);
    }

    public void handleSignTransaction(APDU apdu) {
        context.getCardStateManager().ensureReadyToSign();
        if (context.getPinManager().isMustChangePin()) {
            ISOException.throwIt(CardConstants.SW_PIN_CHANGE_REQUIRED);
        }
        if (!context.getPinManager().isValidated()) {
            ISOException.throwIt(CardConstants.SW_SECURITY_STATUS_NOT_SATISFIED);
        }

        byte[] buffer = apdu.getBuffer();
        short bytesRead = apdu.setIncomingAndReceive();
        short responseLen = context.getSignatureManager().signTransaction(
                buffer, bytesRead, context.getKeyManager(), context.getCounterManager());
        apdu.setOutgoingAndSend((short) 0, responseLen);
        // One-shot PIN: require fresh VERIFY_PIN for each subsequent transaction signature
        context.getPinManager().reset();
    }

    // -------------------------------------------------------------
    // RSA card authentication (INS 0x33 / 0x34 / 0x35)
    // -------------------------------------------------------------

    public void handleGenerateRsaKeyPair() {
        context.getCardStateManager().ensureInitialized();
        context.getKeyManager().generateRsaKeyPair();
    }

    public void handleGetRsaPublicKey(APDU apdu) {
        context.getKeyManager().getRsaModulusLength(); // throws 9A0E when not generated
        byte[] buffer = apdu.getBuffer();
        buffer[(short) 0] = CardConstants.ALG_RSA;
        short modLen = CardConstants.RSA_MODULUS_LEN;
        buffer[(short) 1] = (byte) modLen;
        short written = context.getKeyManager().writeRsaPublicKey(buffer, (short) 2);
        apdu.setOutgoingAndSend((short) 0, (short) (2 + written));
    }

    public void handleAuthenticateCard(APDU apdu) {
        context.getCardStateManager().ensureCardAccessible();
        byte[] buffer = apdu.getBuffer();
        short bytesRead = apdu.setIncomingAndReceive();
        if (bytesRead < CardConstants.AUTH_CHALLENGE_MIN_LEN || bytesRead > CardConstants.AUTH_CHALLENGE_MAX_LEN) {
            ISOException.throwIt(CardConstants.SW_WRONG_DATA);
        }
        short sigLen = context.getSignatureManager().signRsaChallenge(
                context.getKeyManager(), buffer, ISO7816.OFFSET_CDATA, bytesRead, buffer, (short) 0);
        apdu.setOutgoingAndSend((short) 0, sigLen);
    }
}
