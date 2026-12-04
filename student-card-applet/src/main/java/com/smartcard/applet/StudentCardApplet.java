package com.smartcard.applet;

import com.smartcard.applet.command.AppletContext;
import com.smartcard.applet.command.CommandDispatcher;
import javacard.framework.APDU;
import javacard.framework.Applet;

/**
 * Java Card Applet entry point for Smart Student Card.
 */
public class StudentCardApplet extends Applet {

    private final AppletContext context;
    private final CommandDispatcher dispatcher;

    protected StudentCardApplet() {
        this.context = new AppletContext();
        this.dispatcher = new CommandDispatcher(context);
    }

    public static void install(byte[] bArray, short bOffset, byte bLength) {
        StudentCardApplet applet = new StudentCardApplet();
        if (bLength == (byte) 0 || bArray[bOffset] == (byte) 0) {
            applet.register();
        } else {
            applet.register(bArray, (short) (bOffset + 1), bArray[bOffset]);
        }
        AppletLifecycleHook.notifyInstalled(applet);
    }

    @Override
    public boolean select() {
        context.onSessionReset();
        return true;
    }

    @Override
    public void deselect() {
        context.onSessionReset();
    }

    @Override
    public void process(APDU apdu) {
        if (selectingApplet()) {
            return;
        }
        dispatcher.dispatch(apdu);
    }

    /**
     * Exports internal card state for simulator host persistence.
     */
    public CardSnapshot exportSnapshot(String appletAid) {
        return context.exportSnapshot(appletAid);
    }

    /**
     * Restores internal card state from a host snapshot after simulator recreation.
     */
    public void restoreSnapshot(CardSnapshot snapshot) {
        context.restoreSnapshot(snapshot);
    }
}
