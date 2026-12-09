package com.smartcard.simulator.infrastructure.metrics;

import com.smartcard.simulator.infrastructure.registry.SessionRegistry;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.Gauge;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Timer;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.springframework.stereotype.Component;

import java.util.concurrent.TimeUnit;

/**
 * Exposes simulator operational metrics via Micrometer / Spring Boot Actuator.
 */
@Component
public class SimulatorMetrics {

    private final Counter totalSessionsCreated;
    private final Counter sessionExpiredTotal;
    private final Counter sessionCreationFailures;
    private final Counter apduRequestsTotal;
    private final Counter apduErrorsTotal;
    private final Counter simulatorErrorsTotal;
    private final Timer apduExecutionDuration;

    public SimulatorMetrics(MeterRegistry meterRegistry, SessionRegistry sessionRegistry) {
        Gauge.builder("simulator.active_sessions", sessionRegistry, SessionRegistry::countActive)
                .description("Number of currently active simulator sessions")
                .register(meterRegistry);

        this.totalSessionsCreated = Counter.builder("simulator.total_sessions_created")
                .description("Total simulator sessions created")
                .register(meterRegistry);

        this.sessionExpiredTotal = Counter.builder("simulator.session_expired_total")
                .description("Total simulator sessions expired")
                .register(meterRegistry);

        this.sessionCreationFailures = Counter.builder("simulator.session_creation_failures")
                .description("Total failed simulator session creations")
                .register(meterRegistry);

        this.apduRequestsTotal = Counter.builder("simulator.apdu_requests_total")
                .description("Total APDU requests processed")
                .register(meterRegistry);

        this.apduErrorsTotal = Counter.builder("simulator.apdu_errors_total")
                .description("Total APDU executions returning non-9000 status or failing")
                .register(meterRegistry);

        this.simulatorErrorsTotal = Counter.builder("simulator.errors_total")
                .description("Total internal simulator runtime errors")
                .register(meterRegistry);

        this.apduExecutionDuration = Timer.builder("simulator.apdu_execution_duration")
                .description("APDU execution duration")
                .register(meterRegistry);
    }

    public static SimulatorMetrics noop(SessionRegistry sessionRegistry) {
        return new SimulatorMetrics(new SimpleMeterRegistry(), sessionRegistry);
    }

    public void recordSessionCreated() {
        totalSessionsCreated.increment();
    }

    public void recordSessionCreationFailure() {
        sessionCreationFailures.increment();
    }

    public void recordSessionsExpired(int count) {
        if (count > 0) {
            sessionExpiredTotal.increment(count);
        }
    }

    public void recordApduExecution(long durationMs, boolean success) {
        apduRequestsTotal.increment();
        apduExecutionDuration.record(durationMs, TimeUnit.MILLISECONDS);
        if (!success) {
            apduErrorsTotal.increment();
        }
    }

    public void recordSimulatorError() {
        simulatorErrorsTotal.increment();
    }
}
