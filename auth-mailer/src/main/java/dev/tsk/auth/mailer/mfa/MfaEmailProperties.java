package dev.tsk.auth.mailer.mfa;

import dev.tsk.auth.mailer.EmailVerificationProperties;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * {@code tsk.auth.providers.mfa.email.*}: the emailed second-factor code.
 *
 * <pre>
 * tsk.auth.providers.mfa.email:
 *   enabled: true                 # on whenever a real email provider and tsk.auth.jwt.master-secret are set
 *   code-length: 6
 *   code-charset: ALPHANUMERIC    # ALPHANUMERIC (digits 2-9 and consonants) | DIGITS
 *   code-expiry-minutes: 10
 *   max-attempts: 5               # wrong guesses before the code is burned
 *   resend-cooldown-seconds: 30   # the same login asking again within this long gets no second email
 * </pre>
 */
@ConfigurationProperties(prefix = "tsk.auth.providers.mfa.email")
public class MfaEmailProperties {

    private boolean enabled = true;
    private int codeLength = 6;
    private EmailVerificationProperties.Code.Charset codeCharset = EmailVerificationProperties.Code.Charset.ALPHANUMERIC;
    private long codeExpiryMinutes = 10;
    private int maxAttempts = 5;
    private long resendCooldownSeconds = 30;

    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }

    public int getCodeLength() { return codeLength; }
    public void setCodeLength(int codeLength) { this.codeLength = Math.max(4, Math.min(10, codeLength)); }

    public EmailVerificationProperties.Code.Charset getCodeCharset() { return codeCharset; }
    public void setCodeCharset(EmailVerificationProperties.Code.Charset codeCharset) { this.codeCharset = codeCharset; }

    public long getCodeExpiryMinutes() { return codeExpiryMinutes; }
    public void setCodeExpiryMinutes(long codeExpiryMinutes) { this.codeExpiryMinutes = Math.max(1, codeExpiryMinutes); }

    public int getMaxAttempts() { return maxAttempts; }
    public void setMaxAttempts(int maxAttempts) { this.maxAttempts = Math.max(1, maxAttempts); }

    public long getResendCooldownSeconds() { return resendCooldownSeconds; }
    public void setResendCooldownSeconds(long resendCooldownSeconds) { this.resendCooldownSeconds = Math.max(0, resendCooldownSeconds); }
}
