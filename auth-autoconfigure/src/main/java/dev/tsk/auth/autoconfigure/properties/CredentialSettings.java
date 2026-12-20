package dev.tsk.auth.autoconfigure.properties;

/**
 * Settings bound through {@link dev.tsk.auth.autoconfigure.AuthProperties.Credential}; use that type in application code.
 */
public class CredentialSettings {
    private boolean enabled = true;
    private boolean allowEmailLogin = true;
    private boolean allowUsernameLogin = true;
    private boolean allowPinLogin = true;

    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }

    public boolean isAllowEmailLogin() { return allowEmailLogin; }
    public void setAllowEmailLogin(boolean v) { this.allowEmailLogin = v; }

    public boolean isAllowUsernameLogin() { return allowUsernameLogin; }
    public void setAllowUsernameLogin(boolean v) { this.allowUsernameLogin = v; }

    public boolean isAllowPinLogin() { return allowPinLogin; }
    public void setAllowPinLogin(boolean v) { this.allowPinLogin = v; }
}
