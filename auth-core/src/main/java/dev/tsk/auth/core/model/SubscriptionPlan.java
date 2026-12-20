package dev.tsk.auth.core.model;

import java.util.List;
import java.util.Map;

/**
 * The limits and features of one plan version, kept in the database by auth-subscription.
 *
 * tsk-auth enforces these itself:
 * <ul>
 *   <li>{@code maxSessions} — concurrent sessions per user, at login;</li>
 *   <li>{@code maxApiKeys} — active API keys per user, when a key is created;</li>
 *   <li>{@code features} — through auth-subscription's {@code Entitlements} and {@code @RequiresFeature};</li>
 *   <li>{@code quotas} — usage per billing period (key to limit, 0 = unlimited), through its {@code QuotaService}.</li>
 * </ul>
 * {@code trialDays} is the length of the free trial a user may start once (0 = no trial). {@code maxUsers},
 * {@code rateLimitRpm}, {@code storageMb} and {@code support} are informational.
 */
public class SubscriptionPlan {

    private String       id;           // "free", "starter", "pro", "enterprise"
    private String       name;         // "Free", "Starter", "Professional", "Enterprise"
    private String       tier;         // "FREE" | "STARTER" | "PRO" | "ENTERPRISE"
    private int          maxUsers;     // 0 = unlimited
    private int          maxSessions;  // max concurrent sessions per user (0 = unlimited)
    private int          maxApiKeys;   // max API keys per user (0 = unlimited)
    private List<String> features;     // ["password_auth", "totp_mfa", "oauth2", "m2m"]
    private int          rateLimitRpm; // requests per minute (0 = unlimited)
    private long         storageMb;    // 0 = unlimited
    private String       support;      // "community" | "email" | "priority" | "dedicated"
    private Map<String, Long> quotas;  // usage limits per billing period, e.g. {"api-calls": 10000} (0 = unlimited)
    private int          trialDays;    // free trial length (0 = no trial)

    public SubscriptionPlan() {}

    public String getId()           { return id; }
    public void   setId(String v)   { this.id = v; }

    public String getName()         { return name; }
    public void   setName(String v) { this.name = v; }

    public String getTier()         { return tier; }
    public void   setTier(String v) { this.tier = v; }

    public int    getMaxUsers()       { return maxUsers; }
    public void   setMaxUsers(int v)  { this.maxUsers = v; }

    public int    getMaxSessions()    { return maxSessions; }
    public void   setMaxSessions(int v) { this.maxSessions = v; }

    public int    getMaxApiKeys()     { return maxApiKeys; }
    public void   setMaxApiKeys(int v){ this.maxApiKeys = v; }

    public List<String> getFeatures()          { return features; }
    public void         setFeatures(List<String> v) { this.features = v; }

    public int    getRateLimitRpm()   { return rateLimitRpm; }
    public void   setRateLimitRpm(int v) { this.rateLimitRpm = v; }

    public long   getStorageMb()      { return storageMb; }
    public void   setStorageMb(long v){ this.storageMb = v; }

    public String getSupport()        { return support; }
    public void   setSupport(String v){ this.support = v; }

    public Map<String, Long> getQuotas()       { return quotas == null ? Map.of() : quotas; }
    public void   setQuotas(Map<String, Long> v) { this.quotas = v; }

    public int    getTrialDays()      { return trialDays; }
    public void   setTrialDays(int v) { this.trialDays = v; }

    /** The plan's limit for usage {@code key} per period; 0 when unlimited or not set. */
    public long quota(String key) {
        Long v = key == null ? null : getQuotas().get(key);
        return v == null || v < 0 ? 0 : v;
    }

    public boolean hasFeature(String feature) {
        return features != null && features.contains(feature);
    }

    public boolean isSessionLimitReached(int currentSessions) {
        return maxSessions > 0 && currentSessions >= maxSessions;
    }
}
