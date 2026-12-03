package com.smartcard.simulator.infrastructure.registry;

import com.smartcard.simulator.domain.session.SimulatorSession;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

public interface SessionRegistry {
    void save(SimulatorSession session);
    Optional<SimulatorSession> findById(String sessionId);
    void remove(String sessionId);
    boolean exists(String sessionId);
    int countActive();
    List<SimulatorSession> findAll();
    List<SimulatorSession> findExpiredSessions(Instant now, int idleTimeoutMinutes);
}
