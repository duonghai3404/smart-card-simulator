package com.smartcard.applet.manager;

import com.smartcard.applet.CardConstants;
import javacard.framework.ISOException;

/**
 * Manages the lifecycle state of the virtual Java Card applet.
 */
public class CardStateManager {

    private byte cardState;

    public CardStateManager() {
        this.cardState = CardConstants.STATE_UNINITIALIZED;
    }

    public byte getCardState() {
        return cardState;
    }

    public void setCardState(byte cardState) {
        this.cardState = cardState;
    }

    public boolean isUninitialized() {
        return cardState == CardConstants.STATE_UNINITIALIZED;
    }

    public boolean isActive() {
        return cardState == CardConstants.STATE_ACTIVE;
    }

    public void markInitialized() {
        cardState = CardConstants.STATE_INITIALIZED;
    }

    public void markActive() {
        cardState = CardConstants.STATE_ACTIVE;
    }

    public void markBlocked() {
        cardState = CardConstants.STATE_BLOCKED;
    }

    public void ensureNotInitialized() {
        if (cardState != CardConstants.STATE_UNINITIALIZED) {
            ISOException.throwIt(CardConstants.SW_CARD_ALREADY_INIT);
        }
    }

    public void ensureInitialized() {
        if (cardState == CardConstants.STATE_UNINITIALIZED) {
            ISOException.throwIt(CardConstants.SW_CARD_NOT_INITIALIZED);
        }
    }

    public void ensureCardAccessible() {
        if (cardState == CardConstants.STATE_UNINITIALIZED) {
            ISOException.throwIt(CardConstants.SW_CARD_NOT_INITIALIZED);
        }
        if (cardState == CardConstants.STATE_BLOCKED) {
            ISOException.throwIt(CardConstants.SW_CARD_BLOCKED);
        }
        if (cardState == CardConstants.STATE_TERMINATED) {
            ISOException.throwIt(CardConstants.SW_CARD_TERMINATED);
        }
    }

    public void ensureReadyToSign() {
        if (cardState != CardConstants.STATE_ACTIVE) {
            ISOException.throwIt(CardConstants.SW_CONDITIONS_NOT_SATISFIED);
        }
    }

    public void blockCard() {
        ensureInitialized();
        if (cardState == CardConstants.STATE_TERMINATED) {
            ISOException.throwIt(CardConstants.SW_CARD_TERMINATED);
        }
        cardState = CardConstants.STATE_BLOCKED;
    }

    public void unblockCard(boolean keyGenerated) {
        ensureInitialized();
        if (cardState == CardConstants.STATE_TERMINATED) {
            ISOException.throwIt(CardConstants.SW_CARD_TERMINATED);
        }
        cardState = keyGenerated ? CardConstants.STATE_ACTIVE : CardConstants.STATE_INITIALIZED;
    }

    public void reactivateCard(boolean keyGenerated) {
        ensureInitialized();
        cardState = keyGenerated ? CardConstants.STATE_ACTIVE : CardConstants.STATE_INITIALIZED;
    }

    public void terminateCard() {
        ensureInitialized();
        cardState = CardConstants.STATE_TERMINATED;
    }
}
