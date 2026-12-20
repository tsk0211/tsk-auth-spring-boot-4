package dev.tsk.auth.core.port;

/**
 * Port for sending auth-related notifications (OTP codes, magic links).
 *
 * Required by: Email OTP, SMS OTP, Magic Link providers.
 * Those providers will FAIL FAST at startup if no implementation is registered.
 *
 * Provide a @Bean implementing this interface via SMTP, Twilio, AWS SNS, etc.
 */
public interface AuthNotificationPort {

    void sendOtp(String destination, String code, OtpChannel channel);

    void sendMagicLink(String email, String link);

    /**
     * Sends a password-reset link to the user's email address.
     *
     * <p>The {@code link} parameter is the full URL the user must visit to reset their
     * password, e.g. {@code https://app.example.com/auth/reset-password?token=<raw-token>}.
     * The consuming app configures the base URL via
     * {@code tsk.auth.forgot-password.reset-url-base}.
     *
     * <p>The link expires in 15 minutes by default (configurable via
     * {@code tsk.auth.forgot-password.token-expiry-minutes}).
     *
     * <p>Implementations must NOT log or expose the raw token — only the email address.
     */
    void sendPasswordResetLink(String email, String link);

    enum OtpChannel {
        EMAIL,
        SMS,
        WHATSAPP
    }
}
