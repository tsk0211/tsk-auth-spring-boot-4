package dev.tsk.auth.mailer;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * {@code tsk.auth.email-verification.*}.
 *
 * <pre>
 * tsk.auth.email-verification:
 *   required: SOFT                              # OFF | SOFT
 *   mode: BOTH                                  # LINK | CODE | BOTH (default BOTH: either one verifies)
 *   url-base: https://app.example.com           # your FRONTEND; the emailed link is {url-base}{link-path}?token=...
 * </pre>
 *
 * Blocking unverified users is not decided here: set {@code tsk.auth.security.require-verified-email=true} and
 * list the paths that need a verified address.
 */
@ConfigurationProperties(prefix = "tsk.auth.email-verification")
public class EmailVerificationProperties {

    public enum Required { OFF, SOFT, HARD }
    public enum Mode { LINK, CODE, BOTH }

    private Required required = Required.SOFT;
    private Mode mode = Mode.BOTH;
    /** Frontend base URL. Required whenever a real email provider is configured and {@code required} is not OFF. */
    private String urlBase;
    /** Path of the frontend page that reads the token and POSTs it to /auth/verify-email. */
    private String linkPath = "/auth/verify-email";
    private long linkExpiryMinutes = 1440;
    private long codeExpiryMinutes = 10;
    private int maxCodeAttempts = 5;
    /** Minimum gap between two verification emails to the same user: a DB-backed mail-bomb brake that holds across instances. */
    private long resendCooldownSeconds = 60;

    private final Code code = new Code();

    public Code getCode() { return code; }

    /**
     * What the emailed code looks like and how deeply it is checked. Every option is for the owner of the application to
     * choose; the defaults suit a normal user: six characters, easy to read and type, bound to the browser that asked.
     */
    public static class Code {
        public enum Charset { DIGITS, ALPHANUMERIC }

        /** 4 to 10; 6 by default (longer codes are harder to type, and the attempt limit already protects short ones). */
        private int length = 6;
        /** ALPHANUMERIC: digits 2-9 and consonants (no 0/O/1/I/L, no vowels so it cannot spell a word). DIGITS: 0-9. */
        private Charset charset = Charset.ALPHANUMERIC;
        /** No letter appears twice in a row (digits may: "99" is fine). Applies to ALPHANUMERIC. */
        private boolean noRepeatLetters = true;
        /**
         * Bind each code to the browser that requested it through a random handle in an HttpOnly cookie. A code that
         * reaches another device does not work there; use the link on that device instead.
         */
        private boolean challengeHandle = true;
        /** SameSite attribute of the handle cookie: Lax suits a frontend on the same site as the API; None needs HTTPS. */
        private String handleSameSite = "Lax";
        /** Path the handle cookie is limited to; blank means the verifications path under the API base path. */
        private String handleCookiePath;
        /**
         * Extra keyed check digits shown after the code, for example {@code K7M3QD-4821}. The server recomputes them from
         * the code, user, address and token on every attempt and rejects a mismatch before touching the stored hash.
         * 0 (default) switches them off; 4 is typical.
         */
        private int checkTagLength = 0;

        public int getLength() { return length; }
        public void setLength(int length) { this.length = length; }
        public Charset getCharset() { return charset; }
        public void setCharset(Charset charset) { this.charset = charset; }
        public boolean isNoRepeatLetters() { return noRepeatLetters; }
        public void setNoRepeatLetters(boolean noRepeatLetters) { this.noRepeatLetters = noRepeatLetters; }
        public boolean isChallengeHandle() { return challengeHandle; }
        public void setChallengeHandle(boolean challengeHandle) { this.challengeHandle = challengeHandle; }
        public String getHandleCookiePath() { return handleCookiePath; }
        public void setHandleCookiePath(String handleCookiePath) { this.handleCookiePath = handleCookiePath; }

        public String getHandleSameSite() { return handleSameSite; }
        public void setHandleSameSite(String handleSameSite) { this.handleSameSite = handleSameSite; }
        public int getCheckTagLength() { return checkTagLength; }
        public void setCheckTagLength(int checkTagLength) { this.checkTagLength = checkTagLength; }
    }

    public Required getRequired() { return required; }
    public void setRequired(Required required) { this.required = required; }
    public Mode getMode() { return mode; }
    public void setMode(Mode mode) { this.mode = mode; }
    public String getUrlBase() { return urlBase; }
    public void setUrlBase(String urlBase) { this.urlBase = urlBase; }
    public String getLinkPath() { return linkPath; }
    public void setLinkPath(String linkPath) { this.linkPath = linkPath; }
    public long getLinkExpiryMinutes() { return linkExpiryMinutes; }
    public void setLinkExpiryMinutes(long linkExpiryMinutes) { this.linkExpiryMinutes = linkExpiryMinutes; }
    public long getCodeExpiryMinutes() { return codeExpiryMinutes; }
    public void setCodeExpiryMinutes(long codeExpiryMinutes) { this.codeExpiryMinutes = codeExpiryMinutes; }
    public int getMaxCodeAttempts() { return maxCodeAttempts; }
    public void setMaxCodeAttempts(int maxCodeAttempts) { this.maxCodeAttempts = maxCodeAttempts; }
    public long getResendCooldownSeconds() { return resendCooldownSeconds; }
    public void setResendCooldownSeconds(long resendCooldownSeconds) { this.resendCooldownSeconds = resendCooldownSeconds; }

    public boolean sendsLink() { return mode == Mode.LINK || mode == Mode.BOTH; }
    public boolean sendsCode() { return mode == Mode.CODE || mode == Mode.BOTH; }
    public boolean isActive() { return required != Required.OFF; }
}
