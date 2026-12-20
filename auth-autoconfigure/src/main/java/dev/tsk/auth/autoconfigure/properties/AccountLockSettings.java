package dev.tsk.auth.autoconfigure.properties;

import java.time.Duration;

/**
 * The full account lock, bound under {@code tsk.auth.session.account-lock}. When on (the default), reaching
 * {@code tsk.auth.session.account-max-failures} failed sign-ins locks the account on every device, ends its sessions
 * and emails its owner a one-time code; only that code unlocks it. When off, the limit only keeps new devices out
 * until the failure window ends.
 */
public class AccountLockSettings {

    /** Lock the account on every device until the emailed code is entered. Default true. */
    private boolean enabled = true;

    /** How long an unlock code works. Default 15 minutes. */
    private Duration codeTtl = Duration.ofMinutes(15);

    /** Wrong codes allowed before the code is thrown away and a new one must be asked for. Default 5. */
    private int maxCodeAttempts = 5;

    /** Unlock-code requests one email address may make per {@link #requestWindow}. Default 5. */
    private int requestLimit = 5;

    /** The window for {@link #requestLimit}. Default 15 minutes. */
    private Duration requestWindow = Duration.ofMinutes(15);

    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean v) { this.enabled = v; }
    public Duration getCodeTtl() { return codeTtl; }
    public void setCodeTtl(Duration v) { this.codeTtl = v; }
    public int getMaxCodeAttempts() { return maxCodeAttempts; }
    public void setMaxCodeAttempts(int v) { this.maxCodeAttempts = v; }
    public int getRequestLimit() { return requestLimit; }
    public void setRequestLimit(int v) { this.requestLimit = v; }
    public Duration getRequestWindow() { return requestWindow; }
    public void setRequestWindow(Duration v) { this.requestWindow = v; }
}
