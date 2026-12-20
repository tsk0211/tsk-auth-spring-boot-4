package dev.tsk.auth.autoconfigure.properties;

/**
 * Forgot-password (password-reset) configuration.
 *
 * <pre>
 * tsk.auth.forgot-password:
 *   reset-url-base: https://app.mycompany.com     # required — base URL of the frontend
 *   token-expiry-minutes: 15                       # optional — default 15
 * </pre>
 *
 * The {@code reset-url-base} is prepended to {@code /auth/reset-password?token=<raw>}
 * before sending the link via {@link dev.tsk.auth.core.port.AuthNotificationPort#sendPasswordResetLink}.
 *
 * An {@link dev.tsk.auth.core.port.AuthNotificationPort} bean must be registered by
 * the consuming app. Without it, the forgot-password endpoints return HTTP 503.
 */
public class ForgotPasswordSettings {
    /**
     * Base URL of the frontend application.
     * The full reset link is: {@code resetUrlBase + "/auth/reset-password?token=<raw>"}
     * Example: https://app.mycompany.com
     */
    private String resetUrlBase = "http://localhost:4200";

    /**
     * How long (in minutes) a reset token remains valid after it is issued.
     * Default: 15 minutes.
     */
    private long tokenExpiryMinutes = 15;

    /** Password-reset requests allowed per email address in each {@link #requestWindow}. Default: 5. */
    private int requestLimit = 5;

    /** The window for {@link #requestLimit}. Default: 15 minutes. */
    private java.time.Duration requestWindow = java.time.Duration.ofMinutes(15);

    public String getResetUrlBase()               { return resetUrlBase; }
    public void   setResetUrlBase(String v)       { this.resetUrlBase = v; }

    public long getTokenExpiryMinutes()            { return tokenExpiryMinutes; }
    public void setTokenExpiryMinutes(long v)      { this.tokenExpiryMinutes = v; }

    public int getRequestLimit()                   { return requestLimit; }
    public void setRequestLimit(int v)             { this.requestLimit = v; }

    public java.time.Duration getRequestWindow()   { return requestWindow; }
    public void setRequestWindow(java.time.Duration v) { this.requestWindow = v; }
}
