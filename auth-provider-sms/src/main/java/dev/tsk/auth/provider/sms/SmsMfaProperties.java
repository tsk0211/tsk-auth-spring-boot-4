package dev.tsk.auth.provider.sms;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * {@code tsk.auth.providers.mfa.sms.*}. Off by default: v1 ships only a stub sender that logs the message,
 * so turn it on for development, or after registering a real {@code SmsSender} bean.
 *
 * <pre>
 * tsk.auth.providers.mfa.sms:
 *   enabled: false
 *   sender-name: My App            # first words of the text: "My App code: 123456"
 *   code-length: 6
 *   code-expiry-minutes: 5
 *   max-attempts: 5
 *   resend-cooldown-seconds: 30
 * </pre>
 *
 * A phone number is optional on an account, so SMS cannot be the only way in for everyone: it is one of the
 * factors a user may add, never a requirement.
 */
@ConfigurationProperties(prefix = "tsk.auth.providers.mfa.sms")
public class SmsMfaProperties {

    private boolean enabled = false;
    private String senderName = "TSK Auth";
    private int codeLength = 6;
    private long codeExpiryMinutes = 5;
    private int maxAttempts = 5;
    private long resendCooldownSeconds = 30;

    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }

    public String getSenderName() { return senderName; }
    public void setSenderName(String senderName) { this.senderName = senderName; }

    public int getCodeLength() { return codeLength; }
    public void setCodeLength(int codeLength) { this.codeLength = Math.max(4, Math.min(10, codeLength)); }

    public long getCodeExpiryMinutes() { return codeExpiryMinutes; }
    public void setCodeExpiryMinutes(long codeExpiryMinutes) { this.codeExpiryMinutes = Math.max(1, codeExpiryMinutes); }

    public int getMaxAttempts() { return maxAttempts; }
    public void setMaxAttempts(int maxAttempts) { this.maxAttempts = Math.max(1, maxAttempts); }

    public long getResendCooldownSeconds() { return resendCooldownSeconds; }
    public void setResendCooldownSeconds(long resendCooldownSeconds) { this.resendCooldownSeconds = Math.max(0, resendCooldownSeconds); }
}
