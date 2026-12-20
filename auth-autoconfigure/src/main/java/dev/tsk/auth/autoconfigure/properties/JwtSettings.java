package dev.tsk.auth.autoconfigure.properties;

/**
 * Settings bound through {@link dev.tsk.auth.autoconfigure.AuthProperties.Jwt}; use that type in application code.
 */
public class JwtSettings {
    /**
     * Base64-encoded 32-byte master secret.
     * Used to encrypt ALL signing keys (RSA private + AES cookie) before DB storage.
     * This is the ONLY secret that needs to be in shared config (Vault / K8s secret / env var).
     * Generate: openssl rand -base64 32
     * Required.
     */
    private String masterSecret;

    private long accessExpiryMs   = 300_000;       // 5 min
    /** Refresh TTL when "remember me" was checked. */
    private long refreshExpiryMs      = 604_800_000; // 7 days
    /** Refresh TTL when "remember me" was NOT checked — see AuthOrchestrator#issueTokens. */
    private long refreshExpiryShortMs = 14_400_000;  // 4 hours
    /** @deprecated no longer read — every refresh now rotates the token, so there is no
     *  threshold to configure. Kept only so old config files still bind. */
    @Deprecated
    private long refreshRotationThresholdPercent = 10;

    public String getMasterSecret()               { return masterSecret; }
    public void   setMasterSecret(String s)       { this.masterSecret = s; }

    public long getAccessExpiryMs()               { return accessExpiryMs; }
    public void setAccessExpiryMs(long v)         { this.accessExpiryMs = v; }

    public long getRefreshExpiryMs()              { return refreshExpiryMs; }
    public void setRefreshExpiryMs(long v)        { this.refreshExpiryMs = v; }

    public long getRefreshExpiryShortMs()         { return refreshExpiryShortMs; }
    public void setRefreshExpiryShortMs(long v)   { this.refreshExpiryShortMs = v; }

    @Deprecated
    public long getRefreshRotationThresholdPercent()     { return refreshRotationThresholdPercent; }
    @Deprecated
    public void setRefreshRotationThresholdPercent(long v) { this.refreshRotationThresholdPercent = v; }
}
