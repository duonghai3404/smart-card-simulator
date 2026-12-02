package com.smartcard.simulator.domain.apdu;

public record ApduExecutionResult(
        String commandHex,
        String responseHex,
        String dataHex,
        String sw1,
        String sw2,
        String statusWord,
        long executionTimeMs,
        boolean selectSucceeded
) {
}
