package com.smartcard.simulator.application;

import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/**
 * Periodically evicts expired and idle simulator sessions from memory.
 */
@Component
public class SessionCleanupScheduler {

    private final SessionManager sessionManager;

    public SessionCleanupScheduler(SessionManager sessionManager) {
        this.sessionManager = sessionManager;
    }

    @Scheduled(fixedDelayString = "#{${simulator.session.cleanup-interval-seconds:15} * 1000}")
    public void runCleanup() {
        sessionManager.cleanupExpiredSessions();
    }
}
