package com.smartcard.simulator.api.exception;

import org.springframework.http.HttpStatus;

public enum ErrorCode {
    INVALID_REQUEST(HttpStatus.BAD_REQUEST),
    UNAUTHORIZED(HttpStatus.UNAUTHORIZED),
    FORBIDDEN(HttpStatus.FORBIDDEN),
    SESSION_NOT_FOUND(HttpStatus.NOT_FOUND),
    SESSION_BUSY(HttpStatus.CONFLICT),
    INVALID_SESSION_STATE(HttpStatus.CONFLICT),
    APDU_TOO_LARGE(HttpStatus.PAYLOAD_TOO_LARGE),
    INVALID_APDU(HttpStatus.UNPROCESSABLE_ENTITY),
    SESSION_LIMIT_EXCEEDED(HttpStatus.TOO_MANY_REQUESTS),
    SIMULATOR_INTERNAL_ERROR(HttpStatus.INTERNAL_SERVER_ERROR),
    SIMULATOR_UNAVAILABLE(HttpStatus.SERVICE_UNAVAILABLE);

    private final HttpStatus httpStatus;

    ErrorCode(HttpStatus httpStatus) {
        this.httpStatus = httpStatus;
    }

    public HttpStatus getHttpStatus() {
        return httpStatus;
    }
}
