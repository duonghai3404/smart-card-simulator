package com.smartcard.simulator.domain.session;

public enum SessionStatus {
    CREATED,
    INITIALIZING,
    READY,
    APPLET_INSTALLED,
    ACTIVE,
    IDLE,
    ERROR,
    TERMINATED,
    EXPIRED
}
