package dev.tsk.auth.core.authz.engine;

/** The outcome of a {@link PolicyEngine#authorize(AuthorizationContext)} call. */
public record AuthorizationDecision(boolean allowed, String reasonCode) {

    public static final String ALLOWED_REASON = "ALLOWED";

    public static final String NO_ROLE_PERMISSION = "NO_ROLE_PERMISSION";
    public static final String NO_RELATIONSHIP = "NO_RELATIONSHIP";
    public static final String ATTRIBUTE_CONDITION_FAILED = "ATTRIBUTE_CONDITION_FAILED";
    public static final String EXPLICIT_DENY = "EXPLICIT_DENY";
    public static final String UNKNOWN_RESOURCE_TYPE = "UNKNOWN_RESOURCE_TYPE";
    public static final String PORT_ERROR = "PORT_ERROR";
    public static final String NO_RULE_MATCHED = "NO_RULE_MATCHED";

    public static AuthorizationDecision allow() {
        return new AuthorizationDecision(true, ALLOWED_REASON);
    }

    public static AuthorizationDecision deny(String reasonCode) {
        return new AuthorizationDecision(false, reasonCode);
    }
}
