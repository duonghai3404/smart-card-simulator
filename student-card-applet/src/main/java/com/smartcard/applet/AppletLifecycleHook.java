package com.smartcard.applet;

/**
 * Thread-scoped capture hook allowing the host simulator adapter to obtain
 * the StudentCardApplet instance created synchronously during installApplet().
 */
public final class AppletLifecycleHook {

    private static final ThreadLocal<Boolean> CAPTURING = new ThreadLocal<>();
    private static final ThreadLocal<StudentCardApplet> LAST_INSTALLED = new ThreadLocal<>();

    private AppletLifecycleHook() {
    }

    public static void beginCapture() {
        LAST_INSTALLED.remove();
        CAPTURING.set(Boolean.TRUE);
    }

    static void notifyInstalled(StudentCardApplet applet) {
        if (Boolean.TRUE.equals(CAPTURING.get())) {
            LAST_INSTALLED.set(applet);
        }
    }

    public static StudentCardApplet finishCapture() {
        StudentCardApplet applet = LAST_INSTALLED.get();
        clear();
        return applet;
    }

    public static void clear() {
        CAPTURING.remove();
        LAST_INSTALLED.remove();
    }
}
