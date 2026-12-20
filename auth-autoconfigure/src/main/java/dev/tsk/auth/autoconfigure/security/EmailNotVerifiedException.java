package dev.tsk.auth.autoconfigure.security;

/**
 * The caller's token says their email is not verified and this deployment requires it
 * ({@code tsk.auth.security.require-verified-email=true}). Mapped to 403 {@code EMAIL_NOT_VERIFIED}.
 */
public class EmailNotVerifiedException extends RuntimeException {
    public EmailNotVerifiedException() {
        super("Email address is not verified");
    }
}
