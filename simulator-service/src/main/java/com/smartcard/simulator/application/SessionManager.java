package com.smartcard.simulator.application;

import com.licel.jcardsim.smartcardio.CardSimulator;
import com.smartcard.applet.CardConstants;
import com.smartcard.applet.CardSnapshot;
import com.smartcard.simulator.api.exception.ErrorCode;
import com.smartcard.simulator.api.exception.SimulatorException;
import com.smartcard.simulator.config.SimulatorProperties;
import com.smartcard.simulator.domain.apdu.ApduExecutionResult;
import com.smartcard.simulator.domain.session.SessionStatus;
import com.smartcard.simulator.domain.session.SimulatorSession;
import com.smartcard.simulator.infrastructure.jcardsim.JCardSimAdapter;
import com.smartcard.simulator.infrastructure.metrics.SimulatorMetrics;
import com.smartcard.simulator.infrastructure.registry.SessionRegistry;
import com.smartcard.simulator.infrastructure.storage.CardSnapshotCrypto;
import com.smartcard.simulator.infrastructure.storage.CardStateStore;
import com.smartcard.simulator.infrastructure.storage.LocalFileCardStateStore;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Service
public class SessionManager {

    private static final Logger log = LoggerFactory.getLogger(SessionManager.class);

    private final SessionRegistry sessionRegistry;
    private final JCardSimAdapter jCardSimAdapter;
    private final SimulatorProperties properties;
    private final CardStateStore cardStateStore;
    private final CardSnapshotCrypto snapshotCrypto;
    private final SimulatorMetrics metrics;
    private final Object sessionCreationLock = new Object();

    public SessionManager(SessionRegistry sessionRegistry,
                          JCardSimAdapter jCardSimAdapter,
                          SimulatorProperties properties) {
        this(sessionRegistry, jCardSimAdapter, properties,
                new LocalFileCardStateStore(properties),
                new CardSnapshotCrypto(properties),
                SimulatorMetrics.noop(sessionRegistry));
    }

    @Autowired
    public SessionManager(SessionRegistry sessionRegistry,
                          JCardSimAdapter jCardSimAdapter,
                          SimulatorProperties properties,
                          CardStateStore cardStateStore,
                          CardSnapshotCrypto snapshotCrypto,
                          SimulatorMetrics metrics) {
        this.sessionRegistry = sessionRegistry;
        this.jCardSimAdapter = jCardSimAdapter;
        this.properties = properties;
        this.cardStateStore = cardStateStore;
        this.snapshotCrypto = snapshotCrypto;
        this.metrics = metrics;
    }

    public SimulatorSession createSession(String cardId, String profile) {
        synchronized (sessionCreationLock) {
            Instant now = Instant.now();
            int idleTimeout = properties.getSession().getIdleTimeoutMinutes();
            if (cardId != null && !cardId.isBlank()) {
                for (SimulatorSession existing : sessionRegistry.findAll()) {
                    if (cardId.equals(existing.getCardId())) {
                        if (existing.isExpired(now, idleTimeout)) {
                            sessionRegistry.remove(existing.getSessionId());
                        } else {
                            metrics.recordSessionCreationFailure();
                            throw new SimulatorException(ErrorCode.SESSION_BUSY,
                                    "An active simulator session already exists for cardId: " + cardId);
                        }
                    }
                }
            }

            int maxSessions = properties.getSession().getMaxConcurrentSessions();
            if (sessionRegistry.countActive() >= maxSessions) {
                metrics.recordSessionCreationFailure();
                throw new SimulatorException(ErrorCode.SESSION_LIMIT_EXCEEDED,
                        "Maximum concurrent simulator sessions reached: " + maxSessions);
            }

            try {
                String sessionId = "sim_" + UUID.randomUUID().toString().replace("-", "").substring(0, 12);
                CardSimulator simulator = jCardSimAdapter.createSimulator();

                Instant expiresAt = now.plusSeconds(properties.getSession().getTtlMinutes() * 60L);

                SimulatorSession session = new SimulatorSession(
                        sessionId, cardId, profile, simulator, now, expiresAt);

                Optional<byte[]> savedBlob = cardStateStore.load(cardId);
                if (savedBlob.isPresent()) {
                    CardSnapshot snapshot = snapshotCrypto.decrypt(cardId, savedBlob.get());
                    JCardSimAdapter.InstalledApplet restored = jCardSimAdapter.restoreFromSnapshot(simulator, snapshot);
                    session.setAppletInstance(restored.appletInstance());
                    session.setAppletAid(restored.appletAid());
                    session.setAppletInstalled(true);
                    session.setStatus(SessionStatus.APPLET_INSTALLED);
                    log.info("Restored virtual card snapshot for cardId={}, sessionId={}, appletAid={}",
                            cardId, sessionId, restored.appletAid());
                }

                sessionRegistry.save(session);
                metrics.recordSessionCreated();

                log.info("Created simulator sessionId={}, cardId={}, profile={}", sessionId, cardId, profile);
                return session;
            } catch (SimulatorException e) {
                metrics.recordSessionCreationFailure();
                metrics.recordSimulatorError();
                throw e;
            } catch (RuntimeException e) {
                metrics.recordSessionCreationFailure();
                metrics.recordSimulatorError();
                throw e;
            }
        }
    }

    public SimulatorSession getSession(String sessionId) {
        SimulatorSession session = sessionRegistry.findById(sessionId)
                .orElseThrow(() -> new SimulatorException(ErrorCode.SESSION_NOT_FOUND,
                        "Simulator session does not exist: " + sessionId));

        if (session.isExpired(Instant.now(), properties.getSession().getIdleTimeoutMinutes())) {
            session.setStatus(SessionStatus.EXPIRED);
            sessionRegistry.remove(sessionId);
            metrics.recordSessionsExpired(1);
            throw new SimulatorException(ErrorCode.SESSION_NOT_FOUND,
                    "Simulator session has expired: " + sessionId);
        }
        return session;
    }

    public List<SimulatorSession> listActiveSessions() {
        Instant now = Instant.now();
        int idleMinutes = properties.getSession().getIdleTimeoutMinutes();
        return sessionRegistry.findAll().stream()
                .filter(s -> !s.isExpired(now, idleMinutes))
                .sorted(java.util.Comparator.comparing(SimulatorSession::getCreatedAt))
                .toList();
    }

    public List<String> listSavedCardIds() {
        return cardStateStore.listCardIds();
    }

    public CardSnapshot getSessionCardSnapshot(String sessionId) {
        SimulatorSession session = getSession(sessionId);
        acquireLock(session);
        try {
            if (!session.isAppletInstalled() || session.getAppletInstance() == null) {
                throw new SimulatorException(ErrorCode.INVALID_SESSION_STATE,
                        "Applet is not installed in session: " + sessionId);
            }
            return session.getAppletInstance().exportSnapshot(session.getAppletAid());
        } finally {
            session.getExecutionLock().unlock();
        }
    }

    public CardSnapshot getSavedCardSnapshot(String cardId) {
        byte[] savedBlob = cardStateStore.load(cardId)
                .orElseThrow(() -> new SimulatorException(ErrorCode.SESSION_NOT_FOUND,
                        "No persisted snapshot found for cardId: " + cardId));
        return snapshotCrypto.decrypt(cardId, savedBlob);
    }

    public SimulatorSession installApplet(String sessionId, String appletAid, String installParameters) {
        SimulatorSession session = getSession(sessionId);
        acquireLock(session);
        try {
            if (session.getStatus() != SessionStatus.READY) {
                throw new SimulatorException(ErrorCode.INVALID_SESSION_STATE,
                        "Cannot install applet when session is in state: " + session.getStatus());
            }

            JCardSimAdapter.InstalledApplet installed = jCardSimAdapter.installApplet(
                    session.getCardSimulator(), appletAid, installParameters);
            session.setAppletInstance(installed.appletInstance());
            session.setAppletAid(installed.appletAid());
            session.setAppletInstalled(true);
            session.setStatus(SessionStatus.APPLET_INSTALLED);
            session.setLastActivityAt(Instant.now());
            persistSnapshotIfApplicable(session);

            log.info("Installed applet AID={} on sessionId={}", session.getAppletAid(), sessionId);
            return session;
        } finally {
            session.getExecutionLock().unlock();
        }
    }

    public ApduExecutionResult transmitApdu(String sessionId, String commandHex) {
        SimulatorSession session = getSession(sessionId);
        acquireLock(session);
        try {
            if (!session.isAppletInstalled() ||
                    (session.getStatus() != SessionStatus.APPLET_INSTALLED
                            && session.getStatus() != SessionStatus.ACTIVE
                            && session.getStatus() != SessionStatus.IDLE)) {
                throw new SimulatorException(ErrorCode.INVALID_SESSION_STATE,
                        "Session is not ready to receive APDU in state: " + session.getStatus());
            }

            ApduExecutionResult result = jCardSimAdapter.transmit(
                    session.getCardSimulator(),
                    commandHex,
                    properties.getApdu().getExecutionTimeoutMs());
            metrics.recordApduExecution(result.executionTimeMs(), "9000".equals(result.statusWord()));
            session.setLastActivityAt(Instant.now());

            if (result.selectSucceeded()) {
                session.setAppletSelected(true);
                session.setStatus(SessionStatus.ACTIVE);
            } else if (session.getStatus() == SessionStatus.IDLE) {
                session.setStatus(session.isAppletSelected() ? SessionStatus.ACTIVE : SessionStatus.APPLET_INSTALLED);
            }

            if (shouldPersistAfterApdu(result.commandHex(), result.statusWord())) {
                persistSnapshotIfApplicable(session);
            }

            log.debug("APDU executed on sessionId={}, sw={}, durationMs={}",
                    sessionId, result.statusWord(), result.executionTimeMs());
            return result;
        } finally {
            session.getExecutionLock().unlock();
        }
    }

    public SimulatorSession resetSession(String sessionId, String mode) {
        SimulatorSession session = getSession(sessionId);
        acquireLock(session);
        try {
            if ("RECREATE".equalsIgnoreCase(mode)) {
                CardSimulator freshSimulator = jCardSimAdapter.createSimulator();
                session.setCardSimulator(freshSimulator);
                session.setAppletInstance(null);
                session.setAppletInstalled(false);
                session.setAppletSelected(false);
                session.setAppletAid(null);
                session.setStatus(SessionStatus.READY);
                cardStateStore.delete(session.getCardId());
            } else if ("RESET_CARD".equalsIgnoreCase(mode)) {
                jCardSimAdapter.resetCard(session.getCardSimulator());
                session.setAppletSelected(false);
                session.setStatus(session.isAppletInstalled()
                        ? SessionStatus.APPLET_INSTALLED
                        : SessionStatus.READY);
            } else {
                throw new SimulatorException(ErrorCode.INVALID_REQUEST,
                        "Unsupported reset mode: " + mode + ". Expected RESET_CARD or RECREATE");
            }
            session.setLastActivityAt(Instant.now());
            log.info("Reset simulator sessionId={}, mode={}, newStatus={}",
                    sessionId, mode, session.getStatus());
            return session;
        } finally {
            session.getExecutionLock().unlock();
        }
    }

    public Instant terminateSession(String sessionId) {
        SimulatorSession session = sessionRegistry.findById(sessionId).orElse(null);
        Instant now = Instant.now();
        if (session == null) {
            return now;
        }
        acquireLock(session);
        try {
            session.setStatus(SessionStatus.TERMINATED);
            sessionRegistry.remove(sessionId);
            log.info("Terminated simulator sessionId={}", sessionId);
            return now;
        } finally {
            session.getExecutionLock().unlock();
        }
    }

    public int cleanupExpiredSessions() {
        Instant now = Instant.now();
        List<SimulatorSession> expired = sessionRegistry.findExpiredSessions(
                now, properties.getSession().getIdleTimeoutMinutes());
        int count = 0;
        for (SimulatorSession session : expired) {
            if (session.getExecutionLock().tryLock()) {
                try {
                    session.setStatus(SessionStatus.EXPIRED);
                    sessionRegistry.remove(session.getSessionId());
                    count++;
                } finally {
                    session.getExecutionLock().unlock();
                }
            }
        }
        if (count > 0) {
            metrics.recordSessionsExpired(count);
            log.info("Cleaned up {} expired simulator sessions", count);
        }
        return count;
    }

    private void persistSnapshotIfApplicable(SimulatorSession session) {
        if (!properties.getStorage().isEnabled()
                || session.getCardId() == null
                || session.getCardId().isBlank()
                || session.getAppletInstance() == null) {
            return;
        }
        CardSnapshot snapshot = session.getAppletInstance().exportSnapshot(session.getAppletAid());
        byte[] encrypted = snapshotCrypto.encrypt(session.getCardId(), snapshot);
        cardStateStore.save(session.getCardId(), encrypted);
    }

    private boolean shouldPersistAfterApdu(String normalizedCommandHex, String statusWord) {
        if (normalizedCommandHex == null || normalizedCommandHex.length() < 4) {
            return false;
        }
        byte cla = (byte) Integer.parseInt(normalizedCommandHex.substring(0, 2), 16);
        byte ins = (byte) Integer.parseInt(normalizedCommandHex.substring(2, 4), 16);

        if (ins == CardConstants.INS_VERIFY_PIN
                || ins == CardConstants.INS_CHANGE_PIN
                || ins == CardConstants.INS_RESET_PIN) {
            return true;
        }
        if (!"9000".equals(statusWord)) {
            return false;
        }
        if (ins == CardConstants.INS_SET_PROFILE || ins == CardConstants.INS_WRITE_PHOTO) {
            return cla == CardConstants.CLA_PROPRIETARY;
        }
        return ins == CardConstants.INS_INITIALIZE_CARD
                || ins == CardConstants.INS_GENERATE_KEY_PAIR
                || ins == CardConstants.INS_CLEAR_PHOTO
                || ins == CardConstants.INS_BLOCK_CARD
                || ins == CardConstants.INS_UNBLOCK_CARD
                || ins == CardConstants.INS_TERMINATE_CARD
                || ins == CardConstants.INS_SIGN_TRANSACTION
                || ins == CardConstants.INS_AUTHENTICATE_CARD;
    }

    private void acquireLock(SimulatorSession session) {
        if (!session.getExecutionLock().tryLock()) {
            throw new SimulatorException(ErrorCode.SESSION_BUSY,
                    "Simulator session is currently processing another command: " + session.getSessionId());
        }
    }
}
