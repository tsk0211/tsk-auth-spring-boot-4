package dev.tsk.auth.core.authz.rebac;

/** Identifies the actor performing a request: its type (usually {@code "user"}) plus its own id. */
public record PrincipalRef(String principalType, String principalId) {

    public static final String USER_TYPE = "user";

    public PrincipalRef {
        if (principalType == null || principalType.isBlank()) {
            throw new IllegalArgumentException("principalType must not be blank");
        }
        if (principalId == null || principalId.isBlank()) {
            throw new IllegalArgumentException("principalId must not be blank");
        }
    }

    public static PrincipalRef of(String principalType, String principalId) {
        return new PrincipalRef(principalType, principalId);
    }

    public static PrincipalRef user(String userId) {
        return new PrincipalRef(USER_TYPE, userId);
    }
}
