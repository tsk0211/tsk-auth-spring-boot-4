package dev.tsk.auth.core.port;

import java.time.Instant;

/**
 * {@link AuthNotificationPort} extended with the emails the email module sends beyond OTP/magic-link/
 * password-reset: email verification and security alerts.
 *
 * Contract for implementations:
 * <ul>
 *   <li><b>Never log or expose a link or code.</b> Only a masked address and the subject may be logged.</li>
 *   <li>Failures are thrown as unchecked exceptions whose message holds no recipient, link, code or
 *       provider response body.</li>
 * </ul>
 */
public interface AuthEmailNotificationPort extends AuthNotificationPort {

    /** Sends an email-verification message containing a link and/or a short code (either may be null, not both). */
    void sendEmailVerification(String email, String link, String code);

    default void sendEmailVerificationLink(String email, String link) {
        sendEmailVerification(email, link, null);
    }

    default void sendEmailVerificationCode(String email, String code) {
        sendEmailVerification(email, null, code);
    }

    /** Tells the user that something security-relevant happened on their account. */
    void sendSecurityAlert(String email, SecurityAlert alert);

    /**
     * Tells the OLD address that the account's email was changed (so a hijacker cannot redirect the account's
     * mail unnoticed). {@code maskedNewEmail} is already masked. Default is a no-op for implementations that
     * predate this method.
     */
    default void sendEmailChangedNotice(String oldEmail, String maskedNewEmail, Instant at, String ip) {
    }

    /** What happened, when, and — if known — from where. Never carries secrets. */
    record SecurityAlert(Kind kind, String ip, String device, Instant at) {
        public enum Kind {
            PASSWORD_CHANGED, PASSWORD_RESET_COMPLETE, MFA_ENROLLED, MFA_REMOVED, ACCOUNT_LOCKED
        }
    }
}
