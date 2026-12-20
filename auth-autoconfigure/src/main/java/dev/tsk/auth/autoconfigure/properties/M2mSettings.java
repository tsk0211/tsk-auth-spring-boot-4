package dev.tsk.auth.autoconfigure.properties;

import java.util.ArrayList;
import java.util.List;

/**
 * Settings bound through {@link dev.tsk.auth.autoconfigure.AuthProperties.M2m}; use that type in application code.
 */
public class M2mSettings {
    private boolean apiKeysEnabled = false;
    private boolean clientCredentialsEnabled = false;

    public boolean isApiKeysEnabled() { return apiKeysEnabled; }
    public void setApiKeysEnabled(boolean v) { this.apiKeysEnabled = v; }

    public boolean isClientCredentialsEnabled() { return clientCredentialsEnabled; }
    public void setClientCredentialsEnabled(boolean v) { this.clientCredentialsEnabled = v; }

    /**
     * Active API keys one user may hold when no subscription plan decides (0 = unlimited). When the
     * subscription module is enabled the user's plan {@code maxApiKeys} wins instead. Read by
     * auth-provider-m2m straight from the Environment; declared here so it is documented and bound.
     */
    private int maxApiKeysPerUser = 10;

    /** API calls per minute by one key before API_KEY_RATE_ANOMALY is raised (0 = off). Per application instance. */
    private int rateAlertThreshold = 1000;

    /** Minimum minutes between two rate alerts for the same key. */
    private long rateAlertCooldownMinutes = 10;

    /** When non-empty, API keys may only be created with these scopes ("*" only if listed). Empty = any well-formed scope. */
    private List<String> allowedScopes = new ArrayList<>();

    public int getMaxApiKeysPerUser() { return maxApiKeysPerUser; }
    public void setMaxApiKeysPerUser(int v) { this.maxApiKeysPerUser = v; }

    public int getRateAlertThreshold() { return rateAlertThreshold; }
    public void setRateAlertThreshold(int v) { this.rateAlertThreshold = v; }

    public long getRateAlertCooldownMinutes() { return rateAlertCooldownMinutes; }
    public void setRateAlertCooldownMinutes(long v) { this.rateAlertCooldownMinutes = v; }

    public List<String> getAllowedScopes() { return allowedScopes; }
    public void setAllowedScopes(List<String> v) { this.allowedScopes = v; }
}
