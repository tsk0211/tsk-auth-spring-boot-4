package dev.tsk.auth.autoconfigure.properties;

/**
 * Settings bound through {@link dev.tsk.auth.autoconfigure.AuthProperties.Session}; use that type in application code.
 */
public class SessionSettings {
    /**
     * Maximum concurrent active sessions (devices) per user. 0 = unlimited (not recommended
     * for a production deployment — a compromised credential can then be used from unlimited
     * simultaneous sessions with no limit).
     */
    private int maxConcurrent = 10;

    public int  getMaxConcurrent()      { return maxConcurrent; }
    public void setMaxConcurrent(int v) { this.maxConcurrent = v; }

    /**
     * Where the version of each session's newest refresh token is kept, which is how reuse of an old (stolen) refresh
     * token is noticed. {@code auto} (default): Redis when a StringRedisTemplate bean exists, otherwise memory.
     * {@code memory}: per instance and lost on restart (with several instances a stolen token goes unnoticed).
     * {@code redis}: shared, needs a StringRedisTemplate bean. {@code db}: on the session row, correct everywhere,
     * needs nothing extra (JPA or Mongo adapter).
     */
    private String reuseDetection = "auto";

    /**
     * How long a refresh token that was just replaced may still be presented without counting as reuse. Covers two
     * tabs refreshing at once with the same token, and a client retrying a refresh whose response was lost: within
     * the window the server issues another token for the same session instead of revoking it and sending the
     * security email. Enforced on the server and measured from the moment the token was replaced; reuse of an older
     * token, or after the window, still revokes the session. 0 switches the grace off.
     */
    private java.time.Duration refreshReuseGrace = java.time.Duration.ofSeconds(10);

    public java.time.Duration getRefreshReuseGrace() { return refreshReuseGrace; }
    public void setRefreshReuseGrace(java.time.Duration v) { this.refreshReuseGrace = v; }

    /**
     * Per-account brute-force backoff, across all addresses (the per-address lockout cannot see an attack spread over
     * many addresses). After this many failed sign-ins on one account within {@link #accountFailureWindow}, the account
     * is locked on every device until its owner enters the code emailed to them (see {@link AccountLockSettings}). With
     * {@code account-lock.enabled=false}, only devices the user is not already signed in on are refused, and only until
     * the window ends. 0 switches it off. Default 10.
     */
    private int accountMaxFailures = 10;

    /**
     * Per-address lockout: after this many failed sign-ins from one address for one account, that address is refused
     * for {@link #lockoutDuration}. Must be at least 1. Default 5.
     */
    private int lockoutMaxAttempts = 5;

    /** How long the per-address lockout lasts. Default 15 minutes. */
    private java.time.Duration lockoutDuration = java.time.Duration.ofMinutes(15);

    public int getLockoutMaxAttempts() { return lockoutMaxAttempts; }
    public void setLockoutMaxAttempts(int v) { this.lockoutMaxAttempts = v; }
    public java.time.Duration getLockoutDuration() { return lockoutDuration; }
    public void setLockoutDuration(java.time.Duration v) { this.lockoutDuration = v; }

    /**
     * How many messages that cost something (an SMS or email second-factor code) the server sends per user within
     * {@link #mfaSendWindow}, counting both sign-in challenges and enrolment. Past it nothing is sent until the window
     * ends. 0 switches it off.
     */
    private int mfaMaxSends = 10;
    private java.time.Duration mfaSendWindow = java.time.Duration.ofHours(1);

    public int getMfaMaxSends() { return mfaMaxSends; }
    public void setMfaMaxSends(int v) { this.mfaMaxSends = v; }
    public java.time.Duration getMfaSendWindow() { return mfaSendWindow; }
    public void setMfaSendWindow(java.time.Duration v) { this.mfaSendWindow = v; }
    private java.time.Duration accountFailureWindow = java.time.Duration.ofHours(1);

    public int getAccountMaxFailures() { return accountMaxFailures; }
    public void setAccountMaxFailures(int v) { this.accountMaxFailures = v; }
    public java.time.Duration getAccountFailureWindow() { return accountFailureWindow; }
    public void setAccountFailureWindow(java.time.Duration v) { this.accountFailureWindow = v; }

    private AccountLockSettings accountLock = new AccountLockSettings();

    public AccountLockSettings getAccountLock() { return accountLock; }
    public void setAccountLock(AccountLockSettings v) { this.accountLock = v; }

    public String getReuseDetection()      { return reuseDetection; }
    public void   setReuseDetection(String v) { this.reuseDetection = v; }
}
