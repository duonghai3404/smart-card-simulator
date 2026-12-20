package com.smartcard.applet.command;

import com.smartcard.applet.CardConstants;
import javacard.framework.APDU;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.Util;

/**
 * Handles student TLV profile and photo read/write APDU commands.
 */
public class ProfileCommandHandler {

    private final AppletContext context;

    public ProfileCommandHandler(AppletContext context) {
        this.context = context;
    }

    private void ensureProfileAccessAllowed() {
        context.getCardStateManager().ensureCardAccessible();
        if (!context.getPinManager().isValidated()) {
            ISOException.throwIt(CardConstants.SW_SECURITY_STATUS_NOT_SATISFIED);
        }
    }

    public void handleSetProfile(APDU apdu) {
        ensureProfileAccessAllowed();
        byte[] buffer = apdu.getBuffer();
        boolean isChained = (buffer[ISO7816.OFFSET_CLA] == CardConstants.CLA_PROPRIETARY_CHAIN);
        short bytesRead = apdu.setIncomingAndReceive();
        context.getProfileManager().writeProfileChunk(buffer, bytesRead, isChained);
    }

    public void handleGetProfile(APDU apdu) {
        ensureProfileAccessAllowed();
        byte[] buffer = apdu.getBuffer();
        short offset = Util.makeShort(buffer[ISO7816.OFFSET_P1], buffer[ISO7816.OFFSET_P2]);
        short chunkLen = context.getProfileManager().readProfileChunk(buffer, offset);
        apdu.setOutgoingAndSend((short) 0, chunkLen);
    }

    public void handleWritePhoto(APDU apdu) {
        ensureProfileAccessAllowed();
        byte[] buffer = apdu.getBuffer();
        boolean isChained = (buffer[ISO7816.OFFSET_CLA] == CardConstants.CLA_PROPRIETARY_CHAIN);
        short offset = Util.makeShort(buffer[ISO7816.OFFSET_P1], buffer[ISO7816.OFFSET_P2]);
        short bytesRead = apdu.setIncomingAndReceive();
        context.getProfileManager().writePhotoChunk(buffer, offset, bytesRead, isChained);
    }

    public void handleReadPhoto(APDU apdu) {
        ensureProfileAccessAllowed();
        byte[] buffer = apdu.getBuffer();
        short offset = Util.makeShort(buffer[ISO7816.OFFSET_P1], buffer[ISO7816.OFFSET_P2]);
        context.getProfileManager().readPhotoChunk(apdu, offset);
    }

    public void handleGetPhotoInfo(APDU apdu) {
        context.getCardStateManager().ensureCardAccessible();
        byte[] buffer = apdu.getBuffer();
        Util.setShort(buffer, (short) 0, context.getProfileManager().getPhotoLength());
        apdu.setOutgoingAndSend((short) 0, (short) 2);
    }

    public void handleClearPhoto() {
        ensureProfileAccessAllowed();
        context.getProfileManager().clearPhoto();
    }
}
