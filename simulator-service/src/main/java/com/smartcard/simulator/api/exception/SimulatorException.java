package com.smartcard.simulator.api.exception;

public class SimulatorException extends RuntimeException {

    private final ErrorCode errorCode;
    private final Object details;

    public SimulatorException(ErrorCode errorCode, String message) {
        this(errorCode, message, null);
    }

    public SimulatorException(ErrorCode errorCode, String message, Object details) {
        super(message);
        this.errorCode = errorCode;
        this.details = details;
    }

    public ErrorCode getErrorCode() {
        return errorCode;
    }

    public Object getDetails() {
        return details;
    }
}
