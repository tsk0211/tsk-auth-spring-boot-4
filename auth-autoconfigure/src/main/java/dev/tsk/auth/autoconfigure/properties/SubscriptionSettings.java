package dev.tsk.auth.autoconfigure.properties;

/**
 * Settings bound through {@link dev.tsk.auth.autoconfigure.AuthProperties.Subscription}; use that type in application code.
 */
public class SubscriptionSettings {
    /** Default false — enables per-user subscription checks at login + refresh. */
    private boolean enabled = false;
    /**
     * URI to load subscription plan definitions from.
     * Supports http://, https://, ftp:// schemes.
     * Loaded at startup and cached for 24 hours.
     * Example: https://api.myapp.com/subscriptions/plans.json
     */
    private String  configUri;
    private int     cacheHours = 24;
    /**
     * Whether to include subscription status in the JWT access token.
     * Adds a "subscription" claim: { planId, status, expiresAt }
     */
    private boolean includeInJwt = true;

    public boolean isEnabled()               { return enabled; }
    public void    setEnabled(boolean v)     { this.enabled = v; }

    public String getConfigUri()             { return configUri; }
    public void   setConfigUri(String v)     { this.configUri = v; }

    public int  getCacheHours()              { return cacheHours; }
    public void setCacheHours(int v)         { this.cacheHours = v; }

    public boolean isIncludeInJwt()          { return includeInJwt; }
    public void    setIncludeInJwt(boolean v){ this.includeInJwt = v; }
}
