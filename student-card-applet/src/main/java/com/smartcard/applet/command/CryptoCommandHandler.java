package com.smartcard.applet.command;

import com.smartcard.applet.CardConstants;
import javacard.framework.APDU;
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
        context.getCardStateManager().ensureCardAccessible();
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

    /**
     * AUTHENTICATE_CARD (80 52 00 00 20 <32B challenge> 00):
     * PIN-less tap-to-authenticate for classroom attendance / access control.
     * Requires card state ACTIVE; signs ("SSC:AUTH:V1" || cardId(16B) || challenge(32B) || counter(4B))
     * with the card's ECDSA P-256 private key and increments the monotonic counter.
     */
    public void handleAuthenticateCard(APDU apdu) {
        context.getCardStateManager().ensureReadyToSign();

        byte[] buffer = apdu.getBuffer();
        short bytesRead = apdu.setIncomingAndReceive();
        short responseLen = context.getSignatureManager().authenticateCard(
                buffer, bytesRead, context.getCardId(), context.getKeyManager(), context.getCounterManager());
        apdu.setOutgoingAndSend((short) 0, responseLen);
    }
}
