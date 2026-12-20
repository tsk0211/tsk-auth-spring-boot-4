package dev.tsk.auth.core.model;

/**
 * Returned by every AuthProvider.authenticate() call.
 * The orchestrator reads the status to decide what happens next.
 */
public class AuthStepResult {

    public enum Status {
        /** Primary auth done, no MFA required — ready to issue tokens. */
        COMPLETE,
        /** Primary auth done, MFA step required before issuing tokens. */
        MFA_REQUIRED,
        /** Auth failed (bad credentials, expired state, etc.). */
        FAILED,
        /** Async step initiated (e.g. magic link sent) — client must wait. */
        PENDING,
        /** The login in progress no longer exists: finished, expired or never started. */
        GONE
    }

    private final Status status;
    private final String userId;
    private final String stateId;
    private final String message;
    /**
     * The MFA method required for the next step: "TOTP" | "WEBAUTHN" | "EMAIL" | "SMS".
     * Non-null only when status == MFA_REQUIRED.
     */
    private final String mfaType;
    /**
     * Extra data for the client when MFA is required: {@code factors} (the user's active factors as
     * id/type/label maps) and {@code challenge} (what the issued challenge needs answered, e.g. WebAuthn
     * options). Empty otherwise.
     */
    private final java.util.Map<String, Object> details;

    private AuthStepResult(Status status, String userId, String stateId, String message, String mfaType,
                           java.util.Map<String, Object> details) {
        this.status  = status;
        this.userId  = userId;
        this.stateId = stateId;
        this.message = message;
        this.mfaType = mfaType;
        this.details = details;
    }

    private AuthStepResult(Status status, String userId, String stateId, String message, String mfaType) {
        this(status, userId, stateId, message, mfaType, java.util.Map.of());
    }

    public static AuthStepResult complete(String userId) {
        return new AuthStepResult(Status.COMPLETE, userId, null, null, null);
    }

    /**
     * @param mfaType  The MFA method to use next: "TOTP", "WEBAUTHN", "EMAIL" or "SMS".
     */
    public static AuthStepResult mfaRequired(String userId, String stateId, String mfaType) {
        return new AuthStepResult(Status.MFA_REQUIRED, userId, stateId, null, mfaType);
    }

    /** As {@link #mfaRequired(String, String, String)}, with the factor list and challenge data for the client. */
    public static AuthStepResult mfaRequired(String userId, String stateId, String mfaType,
                                             java.util.Map<String, Object> details) {
        return new AuthStepResult(Status.MFA_REQUIRED, userId, stateId, null, mfaType,
                details != null ? details : java.util.Map.of());
    }

    public static AuthStepResult pending(String stateId, String message) {
        return new AuthStepResult(Status.PENDING, null, stateId, message, null);
    }

    /** The login id is spent (finished, expired or unknown): nothing more can be done with it. */
    public static AuthStepResult gone() {
        return new AuthStepResult(Status.GONE, null, null, "This login has ended. Start again.", null);
    }

    public static AuthStepResult failed(String message) {
        return new AuthStepResult(Status.FAILED, null, null, message, null);
    }

    public Status getStatus()  { return status; }
    public String getUserId()  { return userId; }
    public String getStateId() { return stateId; }
    public String getMessage() { return message; }
    public String getMfaType() { return mfaType; }
    public java.util.Map<String, Object> getDetails() { return details; }

    public boolean isComplete()    { return status == Status.COMPLETE; }
    public boolean isMfaRequired() { return status == Status.MFA_REQUIRED; }
    public boolean isFailed()      { return status == Status.FAILED; }
    public boolean isPending()     { return status == Status.PENDING; }
    public boolean isGone()        { return status == Status.GONE; }
}
