package dev.tsk.auth.core.port;

/**
 * What the public verification endpoints need from an email module. Implemented by auth-mailer; when no
 * implementation is on the classpath the endpoints answer 503 and the rest of the library works unchanged.
 *
 * Contract for implementations: never log or return a token, link or code; {@link #resend} must answer
 * the same way whether or not the account exists (the caller returns one generic response either way) and
 * must not let response time reveal which branch ran.
 */
public interface EmailVerificationPort {

    enum Outcome { VERIFIED, INVALID, EXPIRED }

    /**
     * Name of the HttpOnly cookie that carries the challenge handle. When a code is issued the browser that asked for it
     * receives a random handle in this cookie; the code only verifies together with that handle, so a code read from a
     * mailbox is useless from another device. The endpoint passes the cookie value to {@link #verifyCode}.
     */
    String CHALLENGE_COOKIE = "tsk_vh";

    /** Verifies by the long token from the emailed link. */
    Outcome verifyToken(String rawToken, String ip);

    /**
     * Verifies by the short code, which is only valid together with the address it was sent to and, when the challenge
     * handle is enabled, the handle the issuing browser received ("" when there is none).
     */
    Outcome verifyCode(String email, String code, String handle, String ip);

    /**
     * Starts verification of the user's current address after they changed it (purpose EMAIL_CHANGE): issues a
     * token and emails it to the new address, in the background. Does nothing for an unknown, inactive or
     * already verified user.
     */
    void startEmailChangeVerification(String userId);

    /** Sends a fresh verification email if the account exists and is unverified. Rate-limited; runs in the background. */
    void resend(String email, String ip);
}
