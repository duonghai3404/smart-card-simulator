package com.smartcard.applet.command;

import com.smartcard.applet.CardConstants;
import javacard.framework.APDU;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;

/**
 * Validates CLA/chaining and dispatches APDU instructions to domain command handlers.
 */
public class CommandDispatcher {

    private final AppletContext context;
    private final CardLifecycleHandler lifecycleHandler;
    private final PinCommandHandler pinHandler;
    private final CryptoCommandHandler cryptoHandler;
    private final ProfileCommandHandler profileHandler;

    public CommandDispatcher(AppletContext context) {
        this.context = context;
        this.lifecycleHandler = new CardLifecycleHandler(context);
        this.pinHandler = new PinCommandHandler(context);
        this.cryptoHandler = new CryptoCommandHandler(context);
        this.profileHandler = new ProfileCommandHandler(context);
    }

    public void dispatch(APDU apdu) {
        byte[] buffer = apdu.getBuffer();
        byte cla = buffer[ISO7816.OFFSET_CLA];
        byte ins = buffer[ISO7816.OFFSET_INS];

        if (cla != CardConstants.CLA_PROPRIETARY
                && !(cla == CardConstants.CLA_PROPRIETARY_CHAIN
                        && (ins == CardConstants.INS_SET_PROFILE || ins == CardConstants.INS_WRITE_PHOTO))) {
            context.getProfileManager().resetStaging();
            ISOException.throwIt(CardConstants.SW_CLA_NOT_SUPPORTED);
        }

        if (ins != CardConstants.INS_SET_PROFILE && context.getProfileManager().hasPendingStaging()) {
            context.getProfileManager().resetStaging();
        }

        switch (ins) {
            case CardConstants.INS_INITIALIZE_CARD:
                lifecycleHandler.handleInitializeCard(apdu);
                break;
            case CardConstants.INS_GET_CARD_INFO:
                lifecycleHandler.handleGetCardInfo(apdu);
                break;
            case CardConstants.INS_GET_CARD_STATUS:
                lifecycleHandler.handleGetCardStatus(apdu);
                break;
            case CardConstants.INS_GET_CARD_CAPABILITIES:
                lifecycleHandler.handleGetCardCapabilities(apdu);
                break;
            case CardConstants.INS_BLOCK_CARD:
                lifecycleHandler.handleBlockCard();
                break;
            case CardConstants.INS_UNBLOCK_CARD:
                lifecycleHandler.handleUnblockCard(apdu);
                break;
            case CardConstants.INS_TERMINATE_CARD:
                lifecycleHandler.handleTerminateCard();
                break;
            case CardConstants.INS_VERIFY_PIN:
                pinHandler.handleVerifyPin(apdu);
                break;
            case CardConstants.INS_CHANGE_PIN:
                pinHandler.handleChangePin(apdu);
                break;
            case CardConstants.INS_GET_PIN_STATUS:
                pinHandler.handleGetPinStatus(apdu);
                break;
            case CardConstants.INS_RESET_PIN:
                pinHandler.handleResetPin(apdu);
                break;
            case CardConstants.INS_GENERATE_KEY_PAIR:
                cryptoHandler.handleGenerateKeyPair();
                break;
            case CardConstants.INS_GET_PUBLIC_KEY:
                cryptoHandler.handleGetPublicKey(apdu);
                break;
            case CardConstants.INS_GET_TRANSACTION_COUNTER:
                cryptoHandler.handleGetTransactionCounter(apdu);
                break;
            case CardConstants.INS_GET_RSA_PUBLIC_KEY:
                cryptoHandler.handleGetRsaPublicKey(apdu);
                break;
            case CardConstants.INS_AUTHENTICATE_CARD:
                cryptoHandler.handleAuthenticateCard(apdu);
                break;
            case CardConstants.INS_GENERATE_RSA_KEY_PAIR:
                cryptoHandler.handleGenerateRsaKeyPair();
                break;
            case CardConstants.INS_SIGN_TRANSACTION:
                cryptoHandler.handleSignTransaction(apdu);
                break;
            case CardConstants.INS_SET_PROFILE:
                profileHandler.handleSetProfile(apdu);
                break;
            case CardConstants.INS_GET_PROFILE:
                profileHandler.handleGetProfile(apdu);
                break;
            case CardConstants.INS_WRITE_PHOTO:
                profileHandler.handleWritePhoto(apdu);
                break;
            case CardConstants.INS_READ_PHOTO:
                profileHandler.handleReadPhoto(apdu);
                break;
            case CardConstants.INS_GET_PHOTO_INFO:
                profileHandler.handleGetPhotoInfo(apdu);
                break;
            case CardConstants.INS_CLEAR_PHOTO:
                profileHandler.handleClearPhoto();
                break;
            default:
                ISOException.throwIt(CardConstants.SW_INS_NOT_SUPPORTED);
        }
    }
}
