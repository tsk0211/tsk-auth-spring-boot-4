package dev.tsk.auth.core.model;

import java.time.Instant;

/**
 * Per-user subscription status.
 * Returned by SubscriptionPort.getForUser() — implemented by auth-subscription or by the consuming app.
 *
 * The auth module uses this to:
 *   - Block login for SUSPENDED users (and revoke their sessions)
 *   - Check session limits against the plan's maxSessions
 *   - Include subscription info in the JWT ("subscription" claim) when enabled
 *
 * {@code enforced = false} means the subscription is only reported, never used to refuse anything (enforcement mode
 * {@code off} or {@code warn}). {@code warning} carries a short code the client can show, e.g. {@code PAST_DUE}.
 */
public class SubscriptionInfo {

    /**
     * {@code PAST_DUE}: the period ended and the grace period is running; login still works.
     * {@code NONE}: nothing is known (the store could not be read); nothing is refused. A user with no subscription is on
     * the free plan, so there is no "no plan" status.
     */
    public enum Status { ACTIVE, TRIAL, PAST_DUE, SUSPENDED, EXPIRED, CANCELLED, NONE }

    private String  userId;
    private String  planId;      // plan code
    private Status  status;
    private Instant expiresAt;   // null = never expires (lifetime / self-hosted)
    private int     planVersion; // 0 = not versioned (an application's own SubscriptionPort)
    private Instant graceUntil;  // set while PAST_DUE
    private String  warning;     // null = nothing to warn about
    private boolean enforced = true;

    public SubscriptionInfo() {}

    public SubscriptionInfo(String userId, String planId, Status status, Instant expiresAt) {
        this.userId    = userId;
        this.planId    = planId;
        this.status    = status;
        this.expiresAt = expiresAt;
    }

    /** Convenience factory for the most common "active on free tier" result. */
    public static SubscriptionInfo freeTier(String userId) {
        return new SubscriptionInfo(userId, "free", Status.ACTIVE, null);
    }

    public boolean isLoginAllowed() {
        // null status means the consuming app didn't set one — treat as NONE (no subscription
        // restriction). Fail-open is safer here: the consuming app can override getForUser()
        // to enforce stricter rules.
        if (!enforced) return true;
        return status == null || status == Status.NONE || status == Status.ACTIVE
                || status == Status.TRIAL || status == Status.PAST_DUE;
    }

    public boolean isSuspended() {
        return enforced && status == Status.SUSPENDED;
    }

    public String  getUserId()              { return userId; }
    public void    setUserId(String v)      { this.userId = v; }

    public String  getPlanId()             { return planId; }
    public void    setPlanId(String v)     { this.planId = v; }

    public Status  getStatus()             { return status; }
    public void    setStatus(Status v)     { this.status = v; }

    public Instant getExpiresAt()          { return expiresAt; }
    public void    setExpiresAt(Instant v) { this.expiresAt = v; }

    public int     getPlanVersion()        { return planVersion; }
    public void    setPlanVersion(int v)   { this.planVersion = v; }

    public Instant getGraceUntil()          { return graceUntil; }
    public void    setGraceUntil(Instant v) { this.graceUntil = v; }

    public String  getWarning()            { return warning; }
    public void    setWarning(String v)    { this.warning = v; }

    public boolean isEnforced()            { return enforced; }
    public void    setEnforced(boolean v)  { this.enforced = v; }
}
