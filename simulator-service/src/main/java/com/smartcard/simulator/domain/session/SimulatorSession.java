package com.smartcard.simulator.domain.session;

import com.licel.jcardsim.smartcardio.CardSimulator;
import com.smartcard.applet.StudentCardApplet;

import java.time.Instant;
import java.util.concurrent.locks.ReentrantLock;

public class SimulatorSession {

    private final String sessionId;
    private final String cardId;
    private final String profile;
    private final Instant createdAt;
    private final Instant expiresAt;
    private final ReentrantLock executionLock = new ReentrantLock();

    private volatile SessionStatus status;
    private volatile CardSimulator cardSimulator;
    private volatile StudentCardApplet appletInstance;
    private volatile String appletAid;
    private volatile boolean appletInstalled;
    private volatile boolean appletSelected;
    private volatile Instant lastActivityAt;
    private volatile String errorCode;

    public SimulatorSession(String sessionId, String cardId, String profile,
                            CardSimulator cardSimulator, Instant createdAt, Instant expiresAt) {
        this.sessionId = sessionId;
        this.cardId = cardId;
        this.profile = profile;
        this.cardSimulator = cardSimulator;
        this.createdAt = createdAt;
        this.lastActivityAt = createdAt;
        this.expiresAt = expiresAt;
        this.status = SessionStatus.READY;
        this.appletInstalled = false;
        this.appletSelected = false;
    }

    public String getSessionId() {
        return sessionId;
    }

    public String getCardId() {
        return cardId;
    }

    public String getProfile() {
        return profile;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public Instant getExpiresAt() {
        return expiresAt;
    }

    public ReentrantLock getExecutionLock() {
        return executionLock;
    }

    public SessionStatus getStatus() {
        return status;
    }

    public void setStatus(SessionStatus status) {
        this.status = status;
    }

    public CardSimulator getCardSimulator() {
        return cardSimulator;
    }

    public void setCardSimulator(CardSimulator cardSimulator) {
        this.cardSimulator = cardSimulator;
    }

    public StudentCardApplet getAppletInstance() {
        return appletInstance;
    }

    public void setAppletInstance(StudentCardApplet appletInstance) {
        this.appletInstance = appletInstance;
    }

    public String getAppletAid() {
        return appletAid;
    }

    public void setAppletAid(String appletAid) {
        this.appletAid = appletAid;
    }

    public boolean isAppletInstalled() {
        return appletInstalled;
    }

    public void setAppletInstalled(boolean appletInstalled) {
        this.appletInstalled = appletInstalled;
    }

    public boolean isAppletSelected() {
        return appletSelected;
    }

    public void setAppletSelected(boolean appletSelected) {
        this.appletSelected = appletSelected;
    }

    public Instant getLastActivityAt() {
        return lastActivityAt;
    }

    public void setLastActivityAt(Instant lastActivityAt) {
        this.lastActivityAt = lastActivityAt;
    }

    public String getErrorCode() {
        return errorCode;
    }

    public void setErrorCode(String errorCode) {
        this.errorCode = errorCode;
    }

    public boolean isExpired(Instant now, int idleTimeoutMinutes) {
        if (now.isAfter(expiresAt)) {
            return true;
        }
        return lastActivityAt.plusSeconds(idleTimeoutMinutes * 60L).isBefore(now);
    }
}
