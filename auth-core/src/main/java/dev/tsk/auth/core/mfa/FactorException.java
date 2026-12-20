package dev.tsk.auth.core.mfa;

/** A factor operation the caller can fix; the controller maps {@link #getReason()} to an HTTP status. */
public class FactorException extends RuntimeException {

    public enum Reason {
        /** No provider handles that type (or it is switched off). */
        UNSUPPORTED_TYPE,
        /** Unknown factor id, or one that belongs to another user. */
        NOT_FOUND,
        /** The code / attestation did not prove possession. */
        INVALID_PROOF,
        /** The pending factor is too old; start again. */
        EXPIRED,
        /** The request is not valid in the factor's current state (already active, malformed input). */
        INVALID_STATE,
        /** Too many messages were requested for this user; try again later (HTTP 429). */
        TOO_MANY_REQUESTS
    }

    private final Reason reason;

    public FactorException(Reason reason, String message) {
        super(message);
        this.reason = reason;
    }

    public Reason getReason() { return reason; }
}
