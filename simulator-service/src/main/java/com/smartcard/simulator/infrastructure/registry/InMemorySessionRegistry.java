package com.smartcard.simulator.infrastructure.registry;

import com.smartcard.simulator.domain.session.SimulatorSession;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

@Component
public class InMemorySessionRegistry implements SessionRegistry {

    private final Map<String, SimulatorSession> sessions = new ConcurrentHashMap<>();

    @Override
    public void save(SimulatorSession session) {
        sessions.put(session.getSessionId(), session);
    }

    @Override
    public Optional<SimulatorSession> findById(String sessionId) {
        return Optional.ofNullable(sessions.get(sessionId));
    }

    @Override
    public void remove(String sessionId) {
        sessions.remove(sessionId);
    }

    @Override
    public boolean exists(String sessionId) {
        return sessions.containsKey(sessionId);
    }

    @Override
    public int countActive() {
        return sessions.size();
    }

    @Override
    public List<SimulatorSession> findAll() {
        return List.copyOf(sessions.values());
    }

    @Override
    public List<SimulatorSession> findExpiredSessions(Instant now, int idleTimeoutMinutes) {
        return sessions.values().stream()
                .filter(s -> s.isExpired(now, idleTimeoutMinutes))
                .toList();
    }
}
