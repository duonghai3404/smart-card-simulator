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
}
