package dev.tsk.auth.core.password;

/**
 * One reason a new password was refused. {@code code} is stable, for a screen to map to its own text;
 * {@code message} is a plain English default.
 */
public record PasswordViolation(String code, String message) {

    public static final String TOO_SHORT = "PASSWORD_TOO_SHORT";
    public static final String TOO_LONG = "PASSWORD_TOO_LONG";
    public static final String TOO_SIMPLE = "PASSWORD_TOO_SIMPLE";
    public static final String TOO_COMMON = "PASSWORD_TOO_COMMON";
    public static final String CONTAINS_IDENTITY = "PASSWORD_CONTAINS_IDENTITY";
}
